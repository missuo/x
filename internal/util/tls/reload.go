package tls

import (
	"crypto/tls"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/go-gost/core/logger"
)

// certCheckInterval limits how often a handshake looks at the certificate
// files, and so how often a broken renewal is retried and logged.
const certCheckInterval = 10 * time.Second

// fileStamp identifies the content of a file without reading it.
type fileStamp struct {
	modTime time.Time
	size    int64
}

func statFile(name string) (fileStamp, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return fileStamp{}, err
	}
	return fileStamp{modTime: fi.ModTime(), size: fi.Size()}, nil
}

// certReloader serves a certificate from files and picks up a renewed one
// (e.g. written by an ACME client) without a restart. Files are checked during
// handshakes, so it needs no background goroutine and nothing to close.
type certReloader struct {
	certFile, keyFile string
	interval          time.Duration

	mu        sync.Mutex
	cert      *tls.Certificate
	certStamp fileStamp
	keyStamp  fileStamp
	checkedAt time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{
		certFile: certFile,
		keyFile:  keyFile,
		interval: certCheckInterval,
	}
	if _, err := r.reload(); err != nil {
		return nil, err
	}
	r.checkedAt = time.Now()
	return r, nil
}

// reload loads the key pair if either file changed since the last successful
// load, and reports whether it did. The current certificate is kept on error:
// the two files are not replaced atomically, so a mismatched pair is expected
// for a moment and is retried at the next check.
func (r *certReloader) reload() (bool, error) {
	// Stat before reading: a file replaced in between is then seen as changed
	// next time rather than missed.
	certStamp, err := statFile(r.certFile)
	if err != nil {
		return false, err
	}
	keyStamp, err := statFile(r.keyFile)
	if err != nil {
		return false, err
	}
	if r.cert != nil && certStamp == r.certStamp && keyStamp == r.keyStamp {
		return false, nil
	}

	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return false, err
	}
	r.cert, r.certStamp, r.keyStamp = &cert, certStamp, keyStamp
	return true, nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if now := time.Now(); now.Sub(r.checkedAt) >= r.interval {
		r.checkedAt = now
		if changed, err := r.reload(); err != nil {
			logger.Default().Warnf("reload TLS certificate %s: %v, keep using the current one", r.certFile, err)
		} else if changed {
			logger.Default().Infof("reloaded TLS certificate %s", r.certFile)
		}
	}
	return r.cert, nil
}

// ServerCertificate returns the certificate cfg currently serves by default,
// for users that need the certificate itself and not a tls.Config.
func ServerCertificate(cfg *tls.Config) (*tls.Certificate, error) {
	if cfg != nil {
		if len(cfg.Certificates) > 0 {
			return &cfg.Certificates[0], nil
		}
		if cfg.GetCertificate != nil {
			return cfg.GetCertificate(&tls.ClientHelloInfo{})
		}
	}
	return nil, errors.New("tls: no certificate configured")
}
