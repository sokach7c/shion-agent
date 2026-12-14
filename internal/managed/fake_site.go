package managed

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sokach7c/shion-agent/internal/fsutil"
	"github.com/sokach7c/shion-agent/internal/logging"
)

type fakeState struct {
	Access          fakeAccess `json:"access"`
	Removed         bool       `json:"removed"`
	Address         string     `json:"address"`
	Port            int        `json:"port"`
	Enabled         bool       `json:"enabled"`
	Digest          string     `json:"digest"`
	OperationID     string     `json:"operation_id"`
	OperationDigest string     `json:"operation_digest,omitempty"`
	DownloadFailed  string     `json:"download_failed,omitempty"`
}
type fakeSnapshot struct {
	state   fakeState
	running bool
	broken  bool
}
type FakeSite struct {
	root       string
	mu         sync.RWMutex
	state      fakeState
	server     *http.Server
	directory  *os.Root
	tlsCurrent atomic.Pointer[websiteTLS]
	snap       atomic.Pointer[fakeSnapshot]
	instanceID string
	dir        string
	origin     string
	broken     bool
}
type fakeRequest struct {
	Access     fakeAccess `json:"access"`
	InstanceID string     `json:"instance_id"`
	ID         string     `json:"id"`
	Action     string     `json:"action"`
	Address    string     `json:"address"`
	Port       int        `json:"port"`
	URL        string     `json:"url"`
	Digest     string     `json:"digest"`
	Size       int64      `json:"size"`
}

// Download credentials expire independently of the immutable deployment target.
func fakeRequestDigest(q fakeRequest) string {
	q.URL = ""
	raw, _ := json.Marshal(q)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

var errWebsiteDownload = errors.New("website download failed")

type archiveReader struct {
	ctx   context.Context
	input io.Reader
}

func (reader archiveReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.input.Read(buffer)
}

func (f *FakeSite) publishSnapshot() {
	f.snap.Store(&fakeSnapshot{
		state:   f.state,
		running: f.server != nil,
		broken:  f.broken,
	})
}

func snapshotResult(status string, snap fakeSnapshot) map[string]any {
	return map[string]any{
		"status":        status,
		"operation_id":  snap.state.OperationID,
		"address":       snap.state.Address,
		"port":          snap.state.Port,
		"enabled":       snap.state.Enabled,
		"running":       snap.running,
		"digest":        snap.state.Digest,
		"removed":       snap.state.Removed,
		"access":        snap.state.Access,
		"https_running": snap.running && snap.state.Access.HTTPS,
	}
}

func (f *FakeSite) statusResult() (map[string]any, error) {
	if snap := f.snap.Load(); snap != nil {
		if snap.broken {
			return nil, fmt.Errorf("fake site state unavailable")
		}
		return snapshotResult("confirmed", *snap), nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.broken {
		return nil, fmt.Errorf("fake site state unavailable")
	}
	return f.result("confirmed"), nil
}

func (f *FakeSite) open() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.publishSnapshot()
	raw, err := os.ReadFile(filepath.Join(f.dir, "fake-site.json"))
	if err == nil {
		err = json.Unmarshal(raw, &f.state)
	}
	if err != nil && !os.IsNotExist(err) {
		f.broken = true
		return err
	}
	// A durable new operation ID commits the swap. Never restore a backup
	// that cleanup may already have partially removed after commit.
	if _, err := os.Stat(f.root + ".previous"); err == nil {
		previous, readErr := os.ReadFile(filepath.Join(f.dir, "fake-site-previous-state.json"))
		var oldState fakeState
		if readErr != nil || json.Unmarshal(previous, &oldState) != nil {
			f.broken = true
			return fmt.Errorf("recovery state unavailable")
		}
		if f.state.OperationID != oldState.OperationID {
			if err = os.RemoveAll(f.root + ".previous"); err != nil {
				slog.Warn("Website backup cleanup pending", "event", "website.cleanup", "cause", logging.Cause(err))
			}
		} else {
			f.state = oldState
			if err = writeJSON(filepath.Join(f.dir, "fake-site.json"), f.state); err != nil {
				f.broken = true
				return err
			}
			if err = os.RemoveAll(f.root); err != nil {
				f.broken = true
				return err
			}
			if err = os.Rename(f.root+".previous", f.root); err != nil {
				f.broken = true
				return err
			}
		}
		if err = fsutil.SyncDirectory(filepath.Dir(f.root)); err != nil {
			f.broken = true
			return err
		}
	}

	if err := writeJSON(filepath.Join(f.dir, "fake-site.json"), f.state); err != nil {
		f.broken = true
		return err
	}
	if f.state.Enabled {
		return f.start()
	}
	return nil
}
func (f *FakeSite) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stop()
}
func (f *FakeSite) stop() {
	f.tlsCurrent.Store(nil)
	if f.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if f.server.Shutdown(ctx) != nil {
			_ = f.server.Close()
		}
		f.server = nil
	}
	if f.directory != nil {
		_ = f.directory.Close()
		f.directory = nil
	}
	f.publishSnapshot()
}

// openSiteFile opens a regular file, serving a directory through its index.html.
func openSiteFile(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && info.IsDir() {
		_ = file.Close()
		return openSiteFile(root, path.Join(name, "index.html"))
	}
	if err == nil && !info.Mode().IsRegular() {
		err = os.ErrNotExist
	}
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

func (f *FakeSite) start() error {
	if f.server != nil {
		return nil
	}
	if net.ParseIP(f.state.Address) == nil || f.state.Port < 1 || f.state.Port > 65535 {
		return fmt.Errorf("invalid listener")
	}
	if info, err := os.Stat(filepath.Join(f.root, "index.html")); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("index unavailable")
	}
	current, err := loadWebsiteTLS(f.instanceID, f.state.Access)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(f.root)
	if err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			_ = root.Close()
		}
	}()
	f.tlsCurrent.Store(current)
	srv := &http.Server{ErrorLog: logging.ServerLogger("website"), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		// os.Root confines every lookup, including symlinks, to the deployed site.
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "."
		}
		file, info, err := openSiteFile(root, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer file.Close()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, info.Name(), info.ModTime(), file)
	})
	srv.Handler = logging.RecoverHTTP(srv.Handler)
	if current != nil {
		err = f.serveTLS(srv.Handler)
		if err == nil {
			f.directory, started = root, true
		}
		return err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(f.state.Address, strconv.Itoa(f.state.Port)))
	if err != nil {
		return logging.Stage("website_listen", err)
	}
	f.directory, started = root, true
	f.server = srv
	f.publishSnapshot()
	port := f.state.Port
	go func() {
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			slog.Error("Website listener stopped unexpectedly", "event", "fake_site.serve", "port", port, "cause", logging.Cause(err))
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.server == srv {
			f.server = nil
			f.publishSnapshot()
		}
	}()
	return nil
}
func (f *FakeSite) result(status string) map[string]any {
	return snapshotResult(status, fakeSnapshot{state: f.state, running: f.server != nil, broken: f.broken})
}
func (f *FakeSite) operation(ctx context.Context, q fakeRequest, checkSiteSlot func() error) (map[string]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	defer f.publishSnapshot()
	if f.broken {
		return nil, fmt.Errorf("fake site state unavailable")
	}
	if q.Action == "receipt" && q.ID != "" && q.ID == f.state.DownloadFailed {
		return map[string]any{"status": "failed", "operation_id": q.ID, "error_code": "website_download_failed"}, nil
	}
	if q.Action == "receipt" && (q.ID == "" || q.ID != f.state.OperationID) {
		return f.result("unknown"), nil
	}
	if q.Action == "status" || q.Action == "receipt" {
		return f.result("confirmed"), nil
	}
	if !validID.MatchString(q.ID) {
		return nil, fmt.Errorf("invalid operation ID")
	}
	if previous := f.state.OperationID; len(q.ID) < len(previous) || len(q.ID) == len(previous) && q.ID <= previous {
		if q.ID == previous && f.state.OperationDigest == fakeRequestDigest(q) {
			return f.result("confirmed"), nil
		}
		return map[string]any{"status": "failed", "operation_id": q.ID, "error_code": "operation_conflict"}, nil
	}
	if q.Action != "deploy" && q.Action != "configure" && q.Action != "start" && q.Action != "stop" && q.Action != "remove" {
		return nil, fmt.Errorf("invalid action")
	}
	if q.Action == "deploy" || q.Action == "configure" || q.Action == "start" {
		if err := checkSiteSlot(); err != nil {
			return nil, err
		}
	}
	var err error
	result := f.result("unknown")
	old := f.state
	switch q.Action {
	case "deploy":
		err = f.deploy(ctx, q)
	case "configure":
		err = f.configure(q)
	case "start":
		err = f.start()
		if err == nil {
			f.state.Enabled = true
		}
	case "remove":
		f.stop()
		f.state.Enabled = false
		err = os.MkdirAll(filepath.Dir(f.root), 0700)
		if err == nil {
			err = os.RemoveAll(f.root)
		}
		if err == nil {
			err = fsutil.SyncDirectory(filepath.Dir(f.root))
		}
		if err == nil {
			f.state.Digest = ""
			f.state.Removed = true
		}
	case "stop":
		f.stop()
		f.state.Enabled = false
	}
	if err != nil {
		slog.Warn("Website operation failed", "event", "fake_site.operation", "operation_id", q.ID, "instance_id", q.InstanceID, "action", logging.Label(q.Action), "cause", logging.Cause(err))
		if errors.Is(err, errWebsiteDownload) {
			f.state.DownloadFailed = q.ID
			if err := writeJSON(filepath.Join(f.dir, "fake-site.json"), f.state); err != nil {
				return nil, err
			}
			return map[string]any{"status": "failed", "operation_id": q.ID, "error_code": "website_download_failed"}, nil
		}
		result = f.result("failed")
		if f.broken {
			result = f.result("unknown")
		}
		result["error_code"] = "fake_site_operation_failed"
	} else {
		if q.Action != "deploy" {
			f.state.OperationID, f.state.OperationDigest, f.state.DownloadFailed = q.ID, fakeRequestDigest(q), ""
			err = writeJSON(filepath.Join(f.dir, "fake-site.json"), f.state)
		}
		if err != nil {
			f.stop()
			f.state = old
			f.broken = true
			return result, err
		}
		result = f.result("confirmed")
	}
	return result, nil
}
func (f *FakeSite) deploy(ctx context.Context, q fakeRequest) error {
	if _, err := loadWebsiteTLS(q.InstanceID, q.Access); err != nil {
		return err
	}
	if net.ParseIP(q.Address) == nil || q.Port < 1 || q.Port > 65535 {
		return fmt.Errorf("invalid listener")
	}
	target, err := url.Parse(q.URL)
	origin, originErr := url.Parse(f.origin)
	if err != nil || originErr != nil || target.User != nil || target.Fragment != "" || target.Host != origin.Host || target.Scheme != origin.Scheme || (target.Scheme != "http" && target.Scheme != "https") || q.Size < 1 || q.Size > 100<<20 || len(q.Digest) != 64 {
		return fmt.Errorf("invalid download")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", q.URL, nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 120 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return fmt.Errorf("redirect rejected") }}
	resp, err := client.Do(req)
	if err != nil {
		return errWebsiteDownload
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 || resp.StatusCode == 408 || resp.StatusCode == 429 || resp.StatusCode >= 500 {
			return errWebsiteDownload
		}
		return fmt.Errorf("download rejected")
	}
	if err = os.MkdirAll(filepath.Dir(f.root), 0700); err != nil {
		return err
	}
	archive, err := os.CreateTemp(filepath.Dir(f.root), ".fake-site-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	hash := sha256.New()
	count, err := io.Copy(io.MultiWriter(archive, hash), io.LimitReader(resp.Body, q.Size+1))
	if err != nil {
		var networkError net.Error
		if errors.As(err, &networkError) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.Canceled) {
			return errWebsiteDownload
		}
		return err
	}
	if count != q.Size || hex.EncodeToString(hash.Sum(nil)) != q.Digest {
		return fmt.Errorf("archive mismatch")
	}
	reader, err := zip.NewReader(archive, count)
	if err != nil {
		return err
	}
	if len(reader.File) > 10000 {
		return fmt.Errorf("too many entries")
	}
	stage, err := os.MkdirTemp(filepath.Dir(f.root), ".fake-site-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	seen := map[string]bool{}
	var total int64
	for _, entry := range reader.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := strings.TrimSuffix(entry.Name, "/")
		if name == "" || name == "." || strings.Contains(name, "\\") || strings.Contains(name, ":") || strings.HasPrefix(name, "/") || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") || entry.Flags&1 != 0 || seen[name] || (!entry.Mode().IsRegular() && !entry.FileInfo().IsDir()) {
			return fmt.Errorf("unsafe archive")
		}
		seen[name] = true
		target := filepath.Join(stage, filepath.FromSlash(name))
		if entry.FileInfo().IsDir() {
			if err = os.MkdirAll(target, 0700); err != nil {
				return err
			}
			continue
		}
		if entry.UncompressedSize64 > 500<<20 {
			return fmt.Errorf("archive too large")
		}
		total += int64(entry.UncompressedSize64)
		if total > 500<<20 {
			return fmt.Errorf("archive too large")
		}
		if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		input, err := entry.Open()
		if err != nil {
			return err
		}
		output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			input.Close()
			return err
		}
		n, copyErr := io.Copy(output, io.LimitReader(archiveReader{ctx, input}, int64(entry.UncompressedSize64)+1))
		input.Close()
		var syncErr error
		if copyErr == nil && ctx.Err() == nil {
			syncErr = output.Sync()
		}
		closeErr := output.Close()
		if err := ctx.Err(); err != nil {
			return err
		}
		if copyErr != nil || syncErr != nil || closeErr != nil || n != int64(entry.UncompressedSize64) {
			return fmt.Errorf("invalid archive entry")
		}
	}
	root := stage
	if _, err = os.Stat(filepath.Join(root, "index.html")); os.IsNotExist(err) {
		entries, e := os.ReadDir(stage)
		if e != nil || len(entries) != 1 || !entries[0].IsDir() {
			return fmt.Errorf("index missing")
		}
		root = filepath.Join(stage, entries[0].Name())
	}
	info, err := os.Stat(filepath.Join(root, "index.html"))
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("index missing")
	}
	if err = filepath.WalkDir(root, func(name string, entry os.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return fsutil.SyncDirectory(name)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = writeJSON(filepath.Join(f.dir, "fake-site-previous-state.json"), f.state); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	wasRunning := f.server != nil
	originalState := f.state
	f.stop()
	backup := f.root + ".previous"
	hadOld := false
	if oldInfo, statErr := os.Lstat(f.root); statErr == nil {
		if !oldInfo.IsDir() || oldInfo.Mode()&os.ModeSymlink != 0 {
			if wasRunning {
				_ = f.start()
			}
			return fmt.Errorf("invalid site directory")
		}
		if err = os.Rename(f.root, backup); err != nil {
			if wasRunning {
				_ = f.start()
			}
			return err
		}
		hadOld = true
	}
	if err = os.Rename(root, f.root); err != nil {
		if hadOld {
			if restoreErr := os.Rename(backup, f.root); restoreErr != nil {
				f.broken = true
			}
		}
		if wasRunning {
			_ = f.start()
		}
		return err
	}
	f.state.Address, f.state.Port = q.Address, q.Port
	f.state.Enabled, f.state.Removed = originalState.Enabled || originalState.Digest == "", false
	f.state.Access = q.Access
	if f.state.Enabled {
		err = f.start()
	}
	if err != nil {
		f.stop()
		f.state = originalState
		if removeErr := os.RemoveAll(f.root); removeErr != nil {
			f.broken = true
		}
		if hadOld {
			if restoreErr := os.Rename(backup, f.root); restoreErr != nil {
				f.broken = true
			}
		}
		if wasRunning {
			_ = f.start()
		}
		return err
	}
	// Directory entries must reach disk before committing the new identity.
	if err = fsutil.SyncDirectory(filepath.Dir(f.root)); err != nil {
		f.broken = true
		return err
	}
	oldState := f.state
	f.state.Digest = q.Digest
	f.state.OperationID, f.state.OperationDigest, f.state.DownloadFailed = q.ID, fakeRequestDigest(q), ""
	if err = writeJSON(filepath.Join(f.dir, "fake-site.json"), f.state); err != nil {
		f.state = oldState
		f.broken = true
		return err
	}
	if hadOld {
		if err = os.RemoveAll(backup); err != nil {
			slog.Warn("Website backup cleanup pending", "event", "website.cleanup", "cause", logging.Cause(err))
		}
	}
	return nil
}
