package http3

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/go-gost/core/listener"
	xlogger "github.com/go-gost/x/logger"
	mdx "github.com/go-gost/x/metadata"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestListenerQUICVersions(t *testing.T) {
	cert := selfSignedCert(t, "example.com")
	ln := NewListener(
		listener.AddrOption("127.0.0.1:28444"),
		listener.LoggerOption(xlogger.Nop()),
		listener.TLSConfigOption(&tls.Config{Certificates: []tls.Certificate{cert}}),
	).(*http3Listener)
	if err := ln.Init(mdx.NewMetadata(nil)); err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := quic.DialAddr(ctx, "127.0.0.1:28444", &tls.Config{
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
