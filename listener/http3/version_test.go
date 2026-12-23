package http3

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	mdx "github.com/go-gost/x/metadata"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestListenerQUICVersions(t *testing.T) {
	// Init does not report the port it got for ":0", so find a free one first.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()

	cert := selfSignedCert(t, "example.com")
	ln := NewListener(
		listener.AddrOption(addr),
		listener.LoggerOption(xlogger.Nop()),
		listener.TLSConfigOption(&tls.Config{Certificates: []tls.Certificate{cert}}),
	).(*http3Listener)
	if err := ln.Init(mdx.NewMetadata(nil)); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := quic.DialAddr(ctx, addr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{http3.NextProtoH3},
		}, &quic.Config{Versions: []quic.Version{v}})
		cancel()
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		if got := c.ConnectionState().Version; got != v {
			t.Errorf("negotiated %v, want %v", got, v)
		}
		c.CloseWithError(0, "")
	}
}
