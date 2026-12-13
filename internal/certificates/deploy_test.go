package certificates

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func deployment(t *testing.T) (*Service, Request, string) {
	t.Helper()
	// macOS temp paths can contain a /var symlink, correctly rejected by safePath.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	q := Request{ID: "1", Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})), CertificatePath: filepath.Join(dir, "tls", "cert.pem"), KeyPath: filepath.Join(dir, "tls", "key.pem")}
	return New(filepath.Join(dir, "receipts"), Options{AllowedDirs: []string{dir}, CommandsEnabled: true}), q, dir
}
func TestRollbackUsesBoundDirectoryAfterPathSwap(t *testing.T) {
	service, request, dir := deployment(t)
	outside := t.TempDir()
	request.Reload = true
	parent := filepath.Dir(request.CertificatePath)
	calls := 0
	result, err := service.Deploy(t.Context(), request, func() (bool, error) {
		calls++
		if calls != 1 {
			return true, nil
		}
		if err := os.Rename(parent, filepath.Join(dir, "bound")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, parent); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(request.KeyPath, []byte("unchanged"), 0600); err != nil {
			t.Fatal(err)
		}
		return true, errors.New("reload failed")
	})
	if err == nil || result.FileStatus != "rolled_back" {
		t.Fatal(result, err)
	}
	if data, err := os.ReadFile(request.KeyPath); err != nil || string(data) != "unchanged" {
		t.Fatal("rollback followed replaced parent", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bound", "key.pem")); !os.IsNotExist(err) {
		t.Fatal("original file not rolled back", err)
	}
}

func TestPublicChainRejectsOtherPEM(t *testing.T) {
	service, request, _ := deployment(t)
	request.Certificate += request.Key
	if _, err := service.Deploy(t.Context(), request, nil); err == nil {
		t.Fatal("published extra PEM")
	}
	if _, err := os.Stat(request.CertificatePath); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestDeployIsDurableAndCommandsDoNotReplay(t *testing.T) {
	s, q, dir := deployment(t)
	counter := filepath.Join(dir, "executions")
	q.Command = "printf x >> '" + counter + "'"
	result, err := s.Deploy(context.Background(), q, nil)
	if err != nil || result.Status != "success" || result.CommandStatus != "success" {
		t.Fatal(result, err)
	}
	for _, path := range []string{q.CertificatePath, q.KeyPath} {
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			t.Fatal(path, err)
		}
	}
	info, err := os.Stat(q.KeyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private key permissions", err)
	}
	// Reopen, repeat, then evict the receipt: neither path can rerun the shell.
	s = New(s.dir, s.opts)
	if _, err := s.Deploy(context.Background(), q, nil); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 55; i++ {
		if _, err := s.Receipt(strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil || len(files) != 50 {
		t.Fatalf("retention %d %v", len(files), err)
	}
	s = New(s.dir, s.opts)
	if _, err := s.Deploy(context.Background(), q, nil); err == nil {
		t.Fatal("pruned operation accepted")
	}
	receipt, err := s.Receipt(q.ID)
	if err != nil || receipt.Error != "receipt_expired" {
		t.Fatal(receipt, err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "1.json")); !os.IsNotExist(err) {
		t.Fatal("expired receipt recreated", err)
	}
	executions, err := os.ReadFile(counter)
	if err != nil || string(executions) != "x" {
		t.Fatal("shell replay", string(executions), err)
	}
}
func TestDeployRollsBackFilesWhenReloadFails(t *testing.T) {
	s, q, _ := deployment(t)
	if _, err := s.Deploy(context.Background(), q, nil); err != nil {
		t.Fatal(err)
	}
	oldCert, oldKey := q.Certificate, q.Key
	// Another valid leaf lets the reload hook observe the new files before failure.
	_, next, _ := deployment(t)
	q.ID = "2"
	q.Certificate = next.Certificate
	q.Key = next.Key
	q.Reload = true
	calls := 0
	result, err := s.Deploy(context.Background(), q, func() (bool, error) {
		calls++
		cert, _ := os.ReadFile(q.CertificatePath)
		if calls == 1 {
			if string(cert) != q.Certificate {
				t.Error("new certificate was not installed")
			}
			return true, errors.New("reload failed")
		}
		if string(cert) != oldCert {
			t.Error("old certificate was not restored before reload")
		}
		return true, nil
	})
	if err == nil || result.FileStatus != "rolled_back" || calls != 2 {
		t.Fatal(result, err, calls)
	}
	cert, _ := os.ReadFile(q.CertificatePath)
	key, _ := os.ReadFile(q.KeyPath)
	if string(cert) != oldCert || string(key) != oldKey {
		t.Fatal("rollback did not restore original pair")
	}
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
}
func TestRecoverInterruptedDeploymentRestoresPair(t *testing.T) {
	s, q, _ := deployment(t)
	if _, err := s.Deploy(context.Background(), q, nil); err != nil {
		t.Fatal(err)
	}
	j := journal{ID: "2", Files: []oldFile{{Path: q.CertificatePath, Data: []byte(q.Certificate), Mode: 0644, Exists: true}, {Path: q.KeyPath, Data: []byte(q.Key), Mode: 0600, Exists: true}}}
	if err := s.save("2", receipt{Result: Result{Status: "running", FileStatus: "pending"}}); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomic(filepath.Join(s.dir, "transaction.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(q.CertificatePath, []byte("interrupted write"), 0644); err != nil {
		t.Fatal(err)
	}
	restricted := New(s.dir, Options{AllowedDirs: []string{t.TempDir()}})
	if !errors.Is(restricted.Recover(), ErrPathNotAllowed) {
		t.Fatal("recovered outside whitelist")
	}
	if data, err := os.ReadFile(q.CertificatePath); err != nil || string(data) != "interrupted write" {
		t.Fatal("unauthorized restore", err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "transaction.json")); err != nil {
		t.Fatal(err)
	}
	if err := New(s.dir, s.opts).Recover(); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(q.CertificatePath)
	if err != nil || string(restored) != q.Certificate {
		t.Fatal("recover failed", err)
	}
}
func TestCommandRetryRequiresExplicitNewID(t *testing.T) {
	s, q, dir := deployment(t)
	marker := filepath.Join(dir, "command-marker")
	q.Command = "if [ -f '" + marker + "' ]; then exit 0; else touch '" + marker + "'; exit 7; fi"
	result, err := s.Deploy(context.Background(), q, nil)
	if err != nil || result.CommandStatus != "failed" {
		t.Fatal(result, err)
	}
	result, err = s.Deploy(context.Background(), q, nil)
	if err != nil || result.CommandStatus != "failed" {
		t.Fatal("failed hook replayed", result, err)
	}
	q.ID, q.RetryOf = "2", "1"
	result, err = s.Deploy(context.Background(), q, nil)
	if err != nil || result.CommandStatus != "success" {
		t.Fatal("explicit retry failed", result, err)
	}
	q.ID, q.RetryOf = "3", "2"
	if _, err = s.Deploy(context.Background(), q, nil); err == nil || !strings.Contains(err.Error(), "retry not allowed") {
		t.Fatal("successful command retried", err)
	}
}

func TestCertificateAndReceiptParentPermissions(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "certs", "certificate.pem")
	if err := atomic(target, []byte("certificate"), 0644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Dir(target))
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatal("certificate parent", info, err)
	}
	service := New(filepath.Join(root, "receipts"), Options{})
	if err := service.save("1", receipt{}); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(service.dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("receipt parent", info, err)
	}
}

func TestDeployRejectsPathsOutsideAllowedDirectories(t *testing.T) {
	s, q, dir := deployment(t)
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(outside, "cert.pem"), dir + "-sibling/cert.pem", dir} {
		q.CertificatePath = path
		result, err := s.Deploy(context.Background(), q, nil)
		if !errors.Is(err, ErrPathNotAllowed) && path != dir {
			t.Fatalf("%s accepted: %v", path, err)
		}
		if err == nil || result.Status != "failed" || result.FileStatus != "pending" {
			t.Fatal(path, result, err)
		}
		if _, statErr := os.Stat(path); path != dir && !os.IsNotExist(statErr) {
			t.Fatal("rejected deployment wrote", path)
		}
	}
	q.CertificatePath = filepath.Join(outside, "cert.pem")
	result, _ := s.Deploy(context.Background(), q, nil)
	if result.Error != "path_not_allowed" {
		t.Fatal("error code", result.Error)
	}
	if _, err := os.Stat(filepath.Join(s.dir, q.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("rejected deployment left a receipt")
	}
}

func TestDeployRejectsCommandsWhenToolsDisabled(t *testing.T) {
	s, q, dir := deployment(t)
	s.opts.CommandsEnabled = false
	marker := filepath.Join(dir, "ran")
	q.Command = "touch '" + marker + "'"
	result, err := s.Deploy(context.Background(), q, nil)
	if !errors.Is(err, ErrCommandDisabled) || result.Error != "command_disabled" || result.FileStatus != "pending" {
		t.Fatal(result, err)
	}
	if _, err := os.Stat(q.CertificatePath); !os.IsNotExist(err) {
		t.Fatal("files written although the command was rejected")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("command executed while disabled")
	}
	q.Command = ""
	if result, err := s.Deploy(context.Background(), q, nil); err != nil || result.Status != "success" {
		t.Fatal("file-only deployment must still work", result, err)
	}
}
