package http3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	mdx "github.com/go-gost/x/metadata"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func selfSignedCert(t *testing.T, dnsNames ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestStrictSNIListenerMetadataAndGetCertificate(t *testing.T) {
	cert := selfSignedCert(t, "beta.tokens.ci")
	ln := NewListener(
		listener.AddrOption("127.0.0.1:0"),
		listener.TLSConfigOption(&tls.Config{Certificates: []tls.Certificate{cert}}),
		listener.LoggerOption(xlogger.Nop()),
	).(*http3Listener)

	if err := ln.Init(mdx.NewMetadata(map[string]any{"strictSNI": true})); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if !ln.md.strictSNI {
		t.Fatal("strictSNI metadata not parsed")
	}
	if len(ln.server.TLSConfig.Certificates) != 0 {
		t.Fatal("Certificates must be cleared so empty SNI reaches GetCertificate")
	}
	if _, err := ln.server.TLSConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: "beta.tokens.ci"}); err != nil {
		t.Fatalf("matching SNI rejected: %v", err)
	}
	for _, bad := range []string{"", "example.com", "127.0.0.1"} {
		if _, err := ln.server.TLSConfig.GetCertificate(&tls.ClientHelloInfo{ServerName: bad}); err == nil {
			t.Errorf("SNI %q: expected rejection, got nil", bad)
		}
	}
}

func TestStrictSNIQuicHandshake(t *testing.T) {
	cert := selfSignedCert(t, "beta.tokens.ci")
	tlsCfg := withStrictSNI(&tls.Config{Certificates: []tls.Certificate{cert}})

	ql, err := quic.ListenAddrEarly("127.0.0.1:0", http3.ConfigureTLSConfig(tlsCfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			c, err := ql.Accept(ctx)
			if err != nil {
				return
			}
			c.CloseWithError(0, "")
		}
	}()

	dial := func(sni string) error {
		dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer dcancel()
		c, err := quic.DialAddr(dctx, ql.Addr().String(), &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true,
			NextProtos:         []string{http3.NextProtoH3},
		}, nil)
		if err != nil {
			return err
		}
		c.CloseWithError(0, "")
		return nil
	}

	if err := dial("beta.tokens.ci"); err != nil {
		t.Fatalf("matching SNI rejected: %v", err)
	}
	for _, bad := range []string{"", "example.com", "127.0.0.1", "sub.beta.tokens.ci"} {
		if err := dial(bad); err == nil {
			t.Errorf("SNI %q: expected handshake rejection, got nil", bad)
		}
	}
}
