package managed

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sokach7c/shion-agent/internal/logging"
)

type fakeAccess struct {
	Address         string `json:"address"`
	Port            int    `json:"port"`
	HTTPS           bool   `json:"https"`
	Domain          string `json:"domain"`
	HTTPSAddress    string `json:"https_address"`
	HTTPSPort       int    `json:"https_port"`
	CertificateID   string `json:"certificate_id"`
	VersionID       string `json:"version_id"`
	Fingerprint     string `json:"fingerprint"`
	CertificateName string `json:"certificate_name"`
	ExpiresAt       string `json:"expires_at"`
	Untrusted       bool   `json:"untrusted"`
	AutoUpdate      bool   `json:"auto_update"`
	ExecutionID     string `json:"execution_id"`
}

type websiteTLS struct {
	certificate tls.Certificate
	access      fakeAccess
}

func loadWebsiteTLS(instance string, access fakeAccess) (*websiteTLS, error) {
	if !access.HTTPS {
		return nil, nil
	}
	if !validID.MatchString(instance) || !validID.MatchString(access.VersionID) || !validID.MatchString(access.CertificateID) ||
		net.ParseIP(access.HTTPSAddress) == nil || access.HTTPSPort < 1 || access.HTTPSPort > 65535 ||
		access.Domain == "" || len(access.Domain) > 253 || strings.ContainsAny(access.Domain, "*/:@ \\?#") {
		return nil, fmt.Errorf("invalid website TLS configuration")
	}
	directory := filepath.Join("/etc/shion-agent/website-certificates", instance, access.VersionID)
	for current := directory; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("unsafe website certificate directory")
		}
	}
	for _, name := range []string{"fullchain.pem", "key.pem"} {
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("website certificate unavailable")
		}
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(directory, "fullchain.pem"), filepath.Join(directory, "key.pem"))
	if err != nil {
		return nil, fmt.Errorf("invalid website certificate pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("invalid website leaf")
	}
	now := time.Now()
	sum := sha256.Sum256(leaf.Raw)
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname(access.Domain) != nil || hex.EncodeToString(sum[:]) != access.Fingerprint {
		return nil, fmt.Errorf("website certificate binding mismatch")
	}
	pair.Leaf = leaf
	return &websiteTLS{certificate: pair, access: access}, nil
}

func (f *FakeSite) serveTLS(handler http.Handler) error {
	current := f.tlsCurrent.Load()
	if current == nil {
		return nil
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(current.access.HTTPSAddress, strconv.Itoa(current.access.HTTPSPort)))
	if err != nil {
		return logging.Stage("website_tls_listen", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active := f.tlsCurrent.Load()
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if active == nil || !strings.EqualFold(strings.TrimSuffix(host, "."), active.access.Domain) {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	}), ErrorLog: logging.ServerLogger("website_tls"), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		active := f.tlsCurrent.Load()
		if active == nil || !strings.EqualFold(hello.ServerName, active.access.Domain) || !time.Now().Before(active.certificate.Leaf.NotAfter) {
			return nil, fmt.Errorf("website TLS identity unavailable")
		}
		return &active.certificate, nil
	}}
	f.server = srv
	f.publishSnapshot()
	go func() {
		_ = srv.Serve(tls.NewListener(listener, cfg))
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.server == srv {
			f.server = nil
			f.publishSnapshot()
		}
	}()
	if err := f.verifyTLS(current); err != nil {
		_ = srv.Close()
		f.server = nil
		f.publishSnapshot()
		return err
	}
	return nil
}

func (f *FakeSite) verifyTLS(current *websiteTLS) error {
	host := current.access.HTTPSAddress
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	if host == "::" {
		host = "::1"
	}
	address := net.JoinHostPort(host, strconv.Itoa(current.access.HTTPSPort))
	// loadWebsiteTLS already verified keypair, expiry, hostname, and fingerprint,
	// and net.Listen already bound the port. A blocked local loopback self-dial
	// must not tear down a healthy HTTPS listener.
	rawConn, err := (&net.Dialer{Timeout: 2 * time.Second}).Dial("tcp", address)
	if err != nil {
		slog.Warn("Website HTTPS local loopback self-check unreachable; keeping active listener", "event", "fake_site.tls_check", "cause", logging.Cause(err))
		return nil
	}
	roots := x509.NewCertPool()
	roots.AddCert(current.certificate.Leaf)
	conn := tls.Client(rawConn, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: current.access.Domain, RootCAs: roots})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := conn.Handshake(); err != nil {
		return fmt.Errorf("website TLS verification failed")
	}
	peers := conn.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return fmt.Errorf("website TLS certificate missing")
	}
	sum := sha256.Sum256(peers[0].Raw)
	if hex.EncodeToString(sum[:]) != current.access.Fingerprint {
		return fmt.Errorf("website TLS fingerprint mismatch")
	}
	return nil
}

func (f *FakeSite) configure(q fakeRequest) error {
	next, err := loadWebsiteTLS(q.InstanceID, q.Access)
	if err != nil {
		return err
	}
	if net.ParseIP(q.Address) == nil || q.Port < 1 || q.Port > 65535 {
		return fmt.Errorf("invalid listener")
	}
	old := f.state
	wasRunning := f.server != nil
	previousTLS := f.tlsCurrent.Load()
	// A certificate-only change does not restart listeners or revive a stopped site.
	// If the site is enabled but its listener is down (e.g. startup failed on an
	// expired certificate), fall through so configure starts it with the new certificate.
	if old.Address == q.Address && old.Port == q.Port && old.Access.HTTPS == q.Access.HTTPS &&
		old.Access.HTTPSAddress == q.Access.HTTPSAddress && old.Access.HTTPSPort == q.Access.HTTPSPort &&
		(!old.Enabled || wasRunning) {
		f.tlsCurrent.Store(next)
		if next != nil && old.Enabled {
			if err = f.verifyTLS(next); err != nil {
				f.tlsCurrent.Store(previousTLS)
				return err
			}
		}
		f.state.Access = q.Access
		return nil
	}
	f.stop()
	f.state.Address, f.state.Port, f.state.Access = q.Address, q.Port, q.Access
	if old.Enabled {
		err = f.start()
	}
	if err != nil {
		f.stop()
		f.state = old
		if old.Enabled && wasRunning {
			if restoreErr := f.start(); restoreErr != nil {
				f.broken = true
			}
		}
	}
	return err
}
