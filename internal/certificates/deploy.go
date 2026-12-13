// Package certificates implements durable file deployment and non-replayed shell hooks.
package certificates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/receipts"
	"github.com/sokach7c/shion-agent/internal/strictjson"
	"golang.org/x/sys/unix"
)

type Request struct {
	ID              string `json:"id"`
	RetryOf         string `json:"retry_of,omitempty"`
	Certificate     string `json:"fullchain"`
	Key             string `json:"private_key"`
	CertificatePath string `json:"cert_path"`
	KeyPath         string `json:"private_key_path"`
	Reload          bool   `json:"reload"`
	Command         string `json:"command,omitempty"`
	Timeout         int    `json:"command_timeout,omitempty"`
}

// UnmarshalJSON rejects unknown deployment parameters.
func (q *Request) UnmarshalJSON(data []byte) error {
	type plain Request
	return strictjson.Unmarshal(data, (*plain)(q))
}

type Result struct {
	Status        string `json:"status"`
	FileStatus    string `json:"file_status"`
	ReloadStatus  string `json:"reload_status"`
	CommandStatus string `json:"command_status"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	Duration      int64  `json:"duration_ms"`
	Error         string `json:"error_code,omitempty"`
}
type receipt struct {
	Digest        string `json:"digest"`
	BindingDigest string `json:"binding_digest"`
	Result        Result `json:"result"`
}
type oldFile struct {
	parent *os.File
	Path   string
	Data   []byte
	Mode   uint32
	Exists bool
}
type journal struct {
	ID    string
	Files []oldFile
}
type Service struct {
	mu   sync.Mutex
	dir  string
	opts Options
}

// Options bound what a controller deployment may touch on this host.
type Options struct {
	// AllowedDirs lists the directories certificate and key files may be written into.
	AllowedDirs []string
	// CommandsEnabled permits post-deployment shell commands (the Agent's tools_enabled switch).
	CommandsEnabled bool
}

var (
	operationID = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

	// ErrPathNotAllowed rejects target files outside Options.AllowedDirs (error code path_not_allowed).
	ErrPathNotAllowed = errors.New("certificate path outside the Agent's certificate_paths")
	// ErrCommandDisabled rejects post-deployment commands while tools are disabled (error code command_disabled).
	ErrCommandDisabled = errors.New("certificate commands are disabled by tools_enabled")
)

func New(dir string, opts Options) *Service { return &Service{dir: dir, opts: opts} }

// allowedPath requires the file to sit strictly inside one of the allowed directories.
func (s *Service) allowedPath(path string) bool {
	for _, dir := range s.opts.AllowedDirs {
		if strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/") {
			return true
		}
	}
	return false
}

// safePath rejects symbolic links at every existing component, not just the leaf.
func safePath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("invalid path")
	}
	for current := path; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || current == path && !info.Mode().IsRegular() || current != path && !info.IsDir() {
			return fmt.Errorf("unsafe path")
		}
	}
	return nil
}
func atomic(path string, data []byte, mode os.FileMode) error {
	if err := safePath(path); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, ".certificate-*", data, mode)
}
func (s *Service) save(id string, r receipt, protected ...string) error {
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := atomic(filepath.Join(s.dir, id+".json"), data, 0600); err != nil {
		return err
	}
	return receipts.Prune(s.dir, 50, append(protected, id)...)
}
func (j *journal) close() {
	for _, file := range j.Files {
		if file.parent != nil {
			file.parent.Close()
		}
	}
}

func (s *Service) bind(j *journal) error {
	for _, file := range j.Files {
		if !s.allowedPath(file.Path) {
			return ErrPathNotAllowed
		}
		if err := safePath(file.Path); err != nil {
			return err
		}
	}
	for index := range j.Files {
		file := &j.Files[index]
		parent, err := fsutil.OpenParent(file.Path)
		if err != nil {
			return err
		}
		file.parent = parent
	}
	return nil
}

func (file *oldFile) read() error {
	fd, err := unix.Openat(int(file.parent.Fd()), filepath.Base(file.Path), unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	current := os.NewFile(uintptr(fd), file.Path)
	defer current.Close()
	info, err := current.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("unsafe certificate file")
	}
	file.Data, err = io.ReadAll(io.LimitReader(current, 1<<20+1))
	if len(file.Data) > 1<<20 {
		return fmt.Errorf("existing certificate file exceeds limit")
	}
	file.Mode, file.Exists = uint32(info.Mode().Perm()), true
	return err
}

func (s *Service) restore(j journal) error {
	for _, f := range j.Files {
		if f.Exists {
			if err := fsutil.WriteAt(f.parent, f.Path, f.Data, os.FileMode(f.Mode)); err != nil {
				return err
			}
		} else if err := unix.Unlinkat(int(f.parent.Fd()), filepath.Base(f.Path), 0); err != nil && err != unix.ENOENT {
			return err
		} else if err := f.parent.Sync(); err != nil {
			return err
		}
	}
	return s.clearJournal()
}
func (s *Service) clearJournal() error {
	if err := os.Remove(filepath.Join(s.dir, "transaction.json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return fsutil.SyncDirectory(s.dir)
}

// Recover must run before Xray startup. A hook interrupted by a crash is never replayed.
func (s *Service) Recover() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recover()
}
func (s *Service) recover() error {
	data, err := os.ReadFile(filepath.Join(s.dir, "transaction.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var j journal
	if json.Unmarshal(data, &j) != nil || len(j.Files) != 2 || !operationID.MatchString(j.ID) {
		return fmt.Errorf("invalid deployment journal")
	}
	data, err = os.ReadFile(filepath.Join(s.dir, j.ID+".json"))
	if err != nil {
		return err
	}
	var r receipt
	if json.Unmarshal(data, &r) != nil {
		return fmt.Errorf("invalid receipt")
	}
	if r.Result.FileStatus == "success" {
		return s.clearJournal()
	}
	defer j.close()
	if err := s.bind(&j); err != nil {
		return err
	}
	return s.restore(j)
}
func (s *Service) Deploy(ctx context.Context, q Request, reload func() (bool, error)) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	failed := Result{Status: "failed", FileStatus: "pending", ReloadStatus: "skipped", CommandStatus: "skipped"}
	if q.Timeout == 0 {
		q.Timeout = 60
	}
	if q.Timeout < 1 || q.Timeout > 300 || len(q.Command) > 16384 || strings.ContainsRune(q.Command, '\x00') {
		return failed, fmt.Errorf("invalid command settings")
	}
	if !operationID.MatchString(q.ID) || len(q.Certificate) > 512*1024 || len(q.Key) > 128*1024 || q.CertificatePath == q.KeyPath {
		return failed, fmt.Errorf("invalid deployment")
	}
	if q.Command != "" && !s.opts.CommandsEnabled {
		failed.Error = "command_disabled"
		return failed, ErrCommandDisabled
	}
	var chain bytes.Buffer
	for rest := bytes.TrimSpace([]byte(q.Certificate)); len(rest) > 0; {
		block, tail := pem.Decode(rest)
		if block == nil || !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || bytes.Count(rest[:len(rest)-len(tail)], []byte("-----BEGIN ")) != 1 {
			return failed, fmt.Errorf("invalid certificate PEM")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return failed, fmt.Errorf("invalid certificate")
		}
		chain.Write(pem.EncodeToMemory(block))
		rest = bytes.TrimSpace(tail)
	}
	q.Certificate = chain.String()
	pair, err := tls.X509KeyPair(chain.Bytes(), []byte(q.Key))
	if err != nil {
		return failed, fmt.Errorf("invalid certificate pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return failed, fmt.Errorf("certificate is not currently valid")
	}
	if err := s.recover(); err != nil {
		return failed, err
	}
	j := journal{ID: q.ID, Files: []oldFile{{Path: q.CertificatePath}, {Path: q.KeyPath}}}
	defer j.close()
	if err := s.bind(&j); err != nil {
		if errors.Is(err, ErrPathNotAllowed) {
			failed.Error = "path_not_allowed"
		}
		return failed, err
	}
	raw, _ := json.Marshal(q)
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	path := filepath.Join(s.dir, q.ID+".json")
	if data, err := os.ReadFile(path); err == nil {
		var r receipt
		if json.Unmarshal(data, &r) != nil || r.Digest != digest {
			return failed, fmt.Errorf("receipt mismatch")
		}
		if r.Result.Status == "running" {
			r.Result.Status = "unknown"
			if r.Result.CommandStatus == "running" {
				r.Result.CommandStatus = "unknown"
			}
			r.Result.Error = "execution_interrupted"
		}
		if r.Result.CommandStatus == "" {
			r.Result.CommandStatus = "unknown"
		}
		return r.Result, nil
	} else if !os.IsNotExist(err) {
		return failed, err
	}
	if retired, err := receipts.Retired(s.dir, q.ID); err != nil {
		return failed, err
	} else if retired {
		return failed, fmt.Errorf("deployment receipt expired; operation cannot be replayed")
	}
	binding := q
	binding.ID, binding.RetryOf = "", ""
	bindingRaw, _ := json.Marshal(binding)
	bindingSum := sha256.Sum256(bindingRaw)
	r := receipt{Digest: digest, BindingDigest: hex.EncodeToString(bindingSum[:]), Result: failed}
	r.Result.Status = "running"
	for index := range j.Files {
		if err := j.Files[index].read(); err != nil {
			return failed, err
		}
	}
	if err := s.save(q.ID, r, q.RetryOf); err != nil {
		return failed, err
	}
	if q.RetryOf != "" {
		if !operationID.MatchString(q.RetryOf) || q.RetryOf == q.ID || q.Command == "" {
			return failed, fmt.Errorf("invalid command retry")
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, q.RetryOf+".json"))
		if err != nil {
			return failed, err
		}
		var previous receipt
		if json.Unmarshal(raw, &previous) != nil || previous.BindingDigest != r.BindingDigest || previous.Result.FileStatus != "success" || (previous.Result.CommandStatus != "failed" && previous.Result.CommandStatus != "timeout") {
			return failed, fmt.Errorf("command retry not allowed")
		}
		if string(j.Files[0].Data) != q.Certificate || string(j.Files[1].Data) != q.Key {
			return failed, fmt.Errorf("deployed version changed")
		}
		r.Result.FileStatus, r.Result.ReloadStatus = "success", "skipped"
		return s.runCommand(ctx, q, r)
	}
	data, _ := json.Marshal(j)
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return failed, err
	}
	if err := atomic(filepath.Join(s.dir, "transaction.json"), data, 0600); err != nil {
		return failed, err
	}
	err = logging.Stage("write_certificate", fsutil.WriteAt(j.Files[0].parent, q.CertificatePath, chain.Bytes(), 0644))
	if err == nil {
		err = logging.Stage("write_private_key", fsutil.WriteAt(j.Files[1].parent, q.KeyPath, []byte(q.Key), 0600))
	}
	if err == nil && q.Reload {
		if reload == nil {
			err = fmt.Errorf("reload unavailable")
		} else {
			var performed bool
			performed, err = reload()
			err = logging.Stage("reload_runtime", err)
			if !performed && err == nil {
				r.Result.ReloadStatus = "skipped"
			} else if err == nil {
				r.Result.ReloadStatus = "success"
			}
		}
		if err != nil {
			r.Result.ReloadStatus = "failed"
		}
	}
	if err != nil {
		recovery := s.restore(j)
		if recovery == nil && q.Reload && reload != nil {
			_, recovery = reload()
		}
		r.Result.Status = "failed"
		r.Result.FileStatus = "rolled_back"
		r.Result.Error = "deployment_failed"
		if recovery != nil {
			r.Result.FileStatus = "unknown"
			r.Result.Error = "recovery_failed"
		}
		return r.Result, errors.Join(err, logging.Stage("restore_certificate", recovery), logging.Stage("save_receipt", s.save(q.ID, r)))
	}
	r.Result.FileStatus = "success"
	// Commit file deployment durably before removing the recovery journal.
	if err = s.save(q.ID, r); err != nil {
		return r.Result, err
	}
	if err = s.clearJournal(); err != nil {
		return r.Result, err
	}
	return s.runCommand(ctx, q, r)
}

func (s *Service) runCommand(ctx context.Context, q Request, r receipt) (Result, error) {
	if q.Command != "" {
		r.Result.CommandStatus = "running"
		if err := s.save(q.ID, r); err != nil {
			return r.Result, err
		}
		started := time.Now()
		runCtx, cancel := context.WithTimeout(ctx, time.Duration(q.Timeout)*time.Second)
		defer cancel()
		cmd := exec.CommandContext(runCtx, "/bin/sh", "-c", q.Command)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		r.Result.Duration = time.Since(started).Milliseconds()
		code := -1
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		r.Result.ExitCode = &code
		r.Result.CommandStatus = "success"
		if err != nil {
			r.Result.CommandStatus, r.Result.Error = "failed", "command_failed"
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			r.Result.CommandStatus, r.Result.Error = "timeout", "command_timeout"
		} else if runCtx.Err() != nil {
			r.Result.CommandStatus, r.Result.Error = "failed", "command_failed"
		}
		if err != nil {
			slog.Warn("Certificate command failed", "event", "certificate.command", "operation_id", q.ID, "exit_code", code, "error_code", r.Result.Error, "cause", logging.Cause(err), "context_cause", logging.Cause(runCtx.Err()), "duration_ms", r.Result.Duration)
		}
	}
	r.Result.Status = "success"
	if r.Result.Error != "" {
		r.Result.Status = "partial"
	}
	return r.Result, s.save(q.ID, r)
}

func (s *Service) Receipt(id string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !operationID.MatchString(id) {
		return Result{}, fmt.Errorf("invalid operation ID")
	}
	data, err := os.ReadFile(filepath.Join(s.dir, id+".json"))
	if os.IsNotExist(err) {
		if _, journalErr := os.Stat(filepath.Join(s.dir, "transaction.json")); !os.IsNotExist(journalErr) {
			return Result{Status: "unknown", FileStatus: "unknown", ReloadStatus: "unknown", CommandStatus: "unknown", Error: "recovery_failed"}, nil
		}
		if retired, err := receipts.Retired(s.dir, id); err != nil {
			return Result{}, err
		} else if retired {
			return Result{Status: "unknown", FileStatus: "unknown", ReloadStatus: "unknown", CommandStatus: "unknown", Error: "receipt_expired"}, nil
		}
		// Seal the ID before reporting absence: a delayed delivery must not run later.
		r := receipt{Digest: "cancelled-before-execution", Result: Result{Status: "failed", FileStatus: "skipped", ReloadStatus: "skipped", CommandStatus: "skipped", Error: "deployment_not_started"}}
		return r.Result, s.save(id, r)
	}
	if err != nil {
		return Result{}, err
	}
	var r receipt
	if json.Unmarshal(data, &r) != nil {
		return Result{}, fmt.Errorf("invalid receipt")
	}
	if r.Result.Status == "running" {
		r.Result.Status = "unknown"
		if r.Result.CommandStatus == "running" {
			r.Result.CommandStatus = "unknown"
		}
		r.Result.Error = "execution_interrupted"
	}
	if r.Result.CommandStatus == "" {
		r.Result.CommandStatus = "unknown"
	}
	return r.Result, nil
}
