package managed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"
)

func testSelfSignedCert(t *testing.T, dnsName string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, hex.EncodeToString(sum[:])
}

func TestVerifyTLSAllowsUnreachableLoopbackButRejectsMismatchedCert(t *testing.T) {
	cert, fp := testSelfSignedCert(t, "example.test")

	// Reserve then close a loopback port so TCP dial fails cleanly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	site := &FakeSite{}
	unreachable := &websiteTLS{
		certificate: cert,
		access: fakeAccess{
			HTTPS:        true,
			Domain:       "example.test",
			HTTPSAddress: "127.0.0.1",
			HTTPSPort:    closedPort,
			Fingerprint:  fp,
		},
	}
	if err := site.verifyTLS(unreachable); err != nil {
		t.Fatalf("unreachable loopback self-check should be non-fatal, got: %v", err)
	}

	// Start a real TLS listener serving a DIFFERENT certificate to confirm mismatch is still caught.
	otherCert, _ := testSelfSignedCert(t, "example.test")
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{otherCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
	}()
	_, portStr, _ := net.SplitHostPort(tlsLn.Addr().String())
	port, _ := strconv.Atoi(portStr)

	mismatch := &websiteTLS{
		certificate: cert,
		access: fakeAccess{
			HTTPS:        true,
			Domain:       "example.test",
			HTTPSAddress: "127.0.0.1",
			HTTPSPort:    port,
			Fingerprint:  fp,
		},
	}
	if err := site.verifyTLS(mismatch); err == nil {
		t.Fatal("expected TLS verification error for mismatched certificate")
	}
}
