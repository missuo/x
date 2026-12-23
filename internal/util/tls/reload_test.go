package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-gost/core/logger"
	"github.com/go-gost/x/config"
	xlogger "github.com/go-gost/x/logger"
)

func newPEMPair(t *testing.T, serial int64) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// writeAt writes a file with a distinct mtime, so the test does not depend on
// the file system's timestamp resolution.
func writeAt(t *testing.T, name string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(name, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func certSerial(t *testing.T, r *certReloader) int64 {
	t.Helper()
	cert, err := r.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.SerialNumber.Int64()
}

func TestCertReloader(t *testing.T) {
	logger.SetDefault(xlogger.Nop())
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	base := time.Now().Add(-time.Hour)
	cert1, key1 := newPEMPair(t, 1)
	cert2, key2 := newPEMPair(t, 2)
	writeAt(t, certFile, cert1, base)
	writeAt(t, keyFile, key1, base)

	r, err := newCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}

	// Within the interval the files are not looked at.
	writeAt(t, certFile, cert2, base.Add(time.Minute))
	if got := certSerial(t, r); got != 1 {
		t.Fatalf("within the check interval: serial %d, want 1", got)
	}

	// New certificate, old key: keep serving the old pair.
	r.interval = 0
	if got := certSerial(t, r); got != 1 {
		t.Fatalf("mismatched pair: serial %d, want 1", got)
	}

	writeAt(t, keyFile, key2, base.Add(time.Minute))
	if got := certSerial(t, r); got != 2 {
		t.Fatalf("after renewal: serial %d, want 2", got)
	}

	if err := os.Remove(certFile); err != nil {
		t.Fatal(err)
	}
	if got := certSerial(t, r); got != 2 {
		t.Fatalf("missing file: serial %d, want 2", got)
	}
}

func TestCertReloaderMissingFile(t *testing.T) {
	if _, err := LoadServerConfig(&config.TLSConfig{CertFile: "/nonexistent.crt", KeyFile: "/nonexistent.key"}); err == nil {
		t.Fatal("want an error for missing files at startup")
	}
}

func TestLoadServerConfigHandshake(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	certPEM, keyPEM := newPEMPair(t, 7)
	writeAt(t, certFile, certPEM, time.Now())
	writeAt(t, keyFile, keyPEM, time.Now())

	cfg, err := LoadServerConfig(&config.TLSConfig{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := ServerCertificate(cfg); err != nil || c.PrivateKey == nil {
		t.Fatalf("ServerCertificate: %v, %v", c, err)
	}

	for _, sni := range []string{"example.com", ""} {
		cc, sc := net.Pipe()
		go tls.Server(sc, cfg).Handshake()
		client := tls.Client(cc, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		if err := client.Handshake(); err != nil {
			t.Fatalf("SNI %q: %v", sni, err)
		}
		if got := client.ConnectionState().PeerCertificates[0].SerialNumber.Int64(); got != 7 {
			t.Errorf("SNI %q: serial %d, want 7", sni, got)
		}
		cc.Close()
		sc.Close()
	}
}
