package http3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/go-gost/core/listener"
	"github.com/go-gost/core/logger"
	md "github.com/go-gost/core/metadata"
	xctx "github.com/go-gost/x/ctx"
	ictx "github.com/go-gost/x/internal/ctx"
	xnet "github.com/go-gost/x/internal/net"
	xhttp "github.com/go-gost/x/internal/net/http"
	"github.com/go-gost/x/internal/util/quic/congestion"
	"github.com/go-gost/x/internal/util/quic/congestion/bbr"
	mdx "github.com/go-gost/x/metadata"
	"github.com/go-gost/x/registry"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Initial flow control windows of upstream quic-go, and so of Caddy. They are
// sent in the handshake, where the larger defaults of apernet/quic-go would
// tell this server apart. The windows still grow to the same maximum.
const (
	initialStreamReceiveWindow = 512 << 10
	initialConnReceiveWindow   = 768 << 10
)

// initialPacketSize is Caddy's, and the size of the first packet on the wire.
// Path MTU discovery raises it from there.
const initialPacketSize = 1200

// maxHeaderBytes is Caddy's limit for request headers. It is announced in the
// HTTP/3 SETTINGS and applies to the header only, not to tunneled data.
const maxHeaderBytes = 16 << 10

// curvePreferences are the key exchanges Caddy accepts. Go's default also has
// P-384 and P-521.
var curvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}

func init() {
	registry.ListenerRegistry().Register("http3", NewListener)
}

type http3Listener struct {
	server  *http3.Server
	addr    net.Addr
	cqueue  chan net.Conn
	errChan chan error
	logger  logger.Logger
	md      metadata
	options listener.Options
	mu      sync.Mutex
}

func NewListener(opts ...listener.Option) listener.Listener {
	options := listener.Options{}
	for _, opt := range opts {
		opt(&options)
	}
	return &http3Listener{
		logger:  options.Logger,
		options: options,
	}
}

func (l *http3Listener) Init(md md.Metadata) (err error) {
	if err = l.parseMetadata(md); err != nil {
		return
	}

	addr := l.options.Addr
	if addr == "" {
		addr = ":https"
	}

	network := "udp"
	if xnet.IsIPv4(addr) {
		network = "udp4"
	}
	l.addr, err = net.ResolveUDPAddr(network, addr)
	if err != nil {
		return
	}

	tlsConfig := l.options.TLSConfig
	if l.md.strictSNI {
		tlsConfig = withStrictSNI(tlsConfig)
	}
	if tlsConfig != nil && tlsConfig.CurvePreferences == nil {
		tlsConfig = tlsConfig.Clone()
		tlsConfig.CurvePreferences = curvePreferences
	}

	l.server = &http3.Server{
		Addr:      l.options.Addr,
		TLSConfig: tlsConfig,
		QUICConfig: &quic.Config{
			KeepAlivePeriod:      l.md.keepAlivePeriod,
			HandshakeIdleTimeout: l.md.handshakeTimeout,
			MaxIdleTimeout:       l.md.maxIdleTimeout,
			Versions: []quic.Version{
				quic.Version1,
				quic.Version2,
			},
			InitialPacketSize:              initialPacketSize,
			InitialStreamReceiveWindow:     initialStreamReceiveWindow,
			InitialConnectionReceiveWindow: initialConnReceiveWindow,
			MaxIncomingStreams:             int64(l.md.maxStreams),
			Allow0RTT:                      true,
			EnableDatagrams:                l.md.enableDatagrams,
		},
		MaxHeaderBytes:  maxHeaderBytes,
		EnableDatagrams: l.md.enableDatagrams,
		Handler:         http.HandlerFunc(l.handleFunc),
	}
	if l.md.cc != "" {
		l.logger.Infof("congestion control: %s", l.md.cc)
		l.server.ConnContext = func(ctx context.Context, c *quic.Conn) context.Context {
			if l.md.ccAfterAuth {
				return congestion.ContextWithDeferred(ctx, func() {
					l.useCongestionControl(c)
				})
			}
			l.useCongestionControl(c)
			return ctx
		}
	}

	ln, err := quic.ListenAddrEarly(addr, http3.ConfigureTLSConfig(l.server.TLSConfig), l.server.QUICConfig.Clone())
	if err != nil {
		return
	}

	l.cqueue = make(chan net.Conn, l.md.backlog)
	l.errChan = make(chan error, 1)

	go func() {
		if err := l.server.ServeListener(ln); err != nil {
			l.logger.Error(err)
		}
	}()

	return
}

// useCongestionControl replaces the congestion controller of a new QUIC
// connection, the way Hysteria does after authentication. It governs this
// side's sending, i.e. the server to client (download) direction.
func (l *http3Listener) useCongestionControl(c *quic.Conn) {
	l.logger.Debugf("congestion control of %s: %s", c.RemoteAddr(), l.md.cc)
	switch l.md.cc {
	case ccBrutal:
		congestion.UseBrutal(c, l.md.ccUp, l.md.ccDisableLossCompensation)
	case ccBBR:
		congestion.UseBBR(c, bbr.Profile(l.md.ccBBRProfile))
	}
}

// withStrictSNI returns a cloned tls.Config that rejects handshakes whose SNI
// is empty or does not match any loaded certificate's DNS/IP SANs.
func withStrictSNI(base *tls.Config) *tls.Config {
	if base == nil {
		return nil
	}
	cfg := base.Clone()
	origGetCert := cfg.GetCertificate
	certs := make([]tls.Certificate, len(cfg.Certificates))
	for i, c := range cfg.Certificates {
		if c.Leaf == nil && len(c.Certificate) > 0 {
			c.Leaf, _ = x509.ParseCertificate(c.Certificate[0])
		}
		certs[i] = c
	}
	// Clear Certificates so crypto/tls always invokes GetCertificate even when
	// ClientHelloInfo.ServerName is empty (e.g. direct IP probes).
	cfg.Certificates = nil
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		sni := strings.TrimSpace(hello.ServerName)
		if sni == "" {
			return nil, errors.New("tls: missing server name")
		}
		if origGetCert != nil {
			cert, err := origGetCert(hello)
			if err != nil {
				return nil, err
			}
			if cert == nil {
				return nil, fmt.Errorf("tls: no certificate for %q", sni)
			}
			leaf := cert.Leaf
			if leaf == nil && len(cert.Certificate) > 0 {
				leaf, _ = x509.ParseCertificate(cert.Certificate[0])
			}
			if leaf == nil || leaf.VerifyHostname(sni) != nil {
				return nil, fmt.Errorf("tls: unrecognized server name %q", sni)
			}
			return cert, nil
		}
		for i := range certs {
			if certs[i].Leaf != nil && certs[i].Leaf.VerifyHostname(sni) == nil {
				return &certs[i], nil
			}
		}
		return nil, fmt.Errorf("tls: unrecognized server name %q", sni)
	}
	return cfg
}

func (l *http3Listener) Accept() (conn net.Conn, err error) {
	var ok bool
	select {
	case conn = <-l.cqueue:
	case err, ok = <-l.errChan:
		if !ok {
			err = listener.ErrClosed
		}
	}
	return
}

func (l *http3Listener) Addr() net.Addr {
	return l.addr
}

func (l *http3Listener) Close() (err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	select {
	case <-l.errChan:
	default:
		err = l.server.Close()
		l.errChan <- err
		close(l.errChan)
	}
	return nil
}

func (l *http3Listener) handleFunc(w http.ResponseWriter, r *http.Request) {
	remoteAddr, _ := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if remoteAddr == nil {
		remoteAddr = &net.TCPAddr{
			IP: net.IPv4zero,
		}
	}

	ctx := r.Context()
	if clientIP := xhttp.GetClientIP(r); clientIP != nil {
		ctx = xctx.ContextWithSrcAddr(ctx, &net.UDPAddr{IP: clientIP})
	}

	ctx = ictx.ContextWithMetadata(ctx, mdx.NewMetadata(map[string]any{
		"r": r,
		"w": w,
	}))

	conn := &conn{
		laddr:  l.addr,
		raddr:  remoteAddr,
		closed: make(chan struct{}),
		ctx:    ctx,
	}

	select {
	case l.cqueue <- conn:
	default:
		l.logger.Warnf("connection queue is full, client %s discarded", r.RemoteAddr)
		return
	}

	<-conn.Done()
}
