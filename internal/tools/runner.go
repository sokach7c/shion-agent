// Package tools executes controller-dispatched shell tool scripts with SHA-256
// verification, stdin delivery, bounded output buffers, process-group cleanup
// and a separate structured JSON result channel.
package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sokach7c/shion-agent/internal/logging"
	"github.com/sokach7c/shion-agent/internal/maintenance"
)

const (
	MaxScriptBytes     = 256 * 1024
	MaxOutputBytes     = 256 * 1024
	MaxResultBytes     = 64 * 1024
	MaxEnvVars         = 32
	MaxEnvValueBytes   = 4096
	MaxRunTimeout      = 300
	DefaultRunTimeout  = 60
	MaxInspectTimeout  = 30
	DefaultInspectTime = 15
	maxRetainedRuns    = 32
	maxConcurrentRuns  = 4
	gracefulKillDelay  = 3 * time.Second
)

var (
	ErrDisabled = errors.New("tools execution disabled on this agent")
	ErrInvalid  = errors.New("invalid tool request")
	ErrConflict = errors.New("tool execution conflict")
	ErrBusy     = errors.New("tool execution capacity or maintenance busy")

	validToolID   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	validExecID   = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	validSHA256   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	validEnvKey   = regexp.MustCompile(`^(SHION_ACTION|SHION_PARAM_[A-Z0-9_]{1,64})$`)
	allowedShells = map[string]string{
		"sh":   "sh",
		"bash": "bash",
	}
)

type Request struct {
	ID             string            `json:"id,omitempty"`
	Action         string            `json:"action"`
	ToolID         string            `json:"tool_id,omitempty"`
	Interpreter    string            `json:"interpreter,omitempty"`
	Script         string            `json:"script,omitempty"`
	SHA256         string            `json:"sha256,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Exclusive      bool              `json:"exclusive,omitempty"`
	LogOffset      int               `json:"log_offset,omitempty"`
}

type Response struct {
	ID         string          `json:"id,omitempty"`
	ToolID     string          `json:"tool_id,omitempty"`
	Status     string          `json:"status"`
	ExitCode   *int            `json:"exit_code,omitempty"`
	Output     string          `json:"output"`
	NextOffset int             `json:"next_offset"`
	TotalBytes int             `json:"total_bytes"`
	Truncated  bool            `json:"truncated"`
	Result     json.RawMessage `json:"result,omitempty"`
	DurationMs int64           `json:"duration_ms"`
	Error      string          `json:"error,omitempty"`
	ErrorCode  string          `json:"error_code,omitempty"`
}

type Options struct {
	Root     context.Context
	Gate     *maintenance.Gate
	StateDir string
	Enabled  bool
}

type Runner struct {
	root     context.Context
	gate     *maintenance.Gate
	stateDir string
	enabled  bool

	mu      sync.Mutex
	closing bool
	runs    map[string]*execution
	order   []string
	active  int
	wg      sync.WaitGroup
}

type execution struct {
	id      string
	toolID  string
	digest  [32]byte
	started time.Time

	mu        sync.Mutex
	status    string
	exitCode  *int
	buf       []byte
	total     int
	truncated bool
	result    json.RawMessage
	errText   string
	errCode   string
	finished  time.Time
	cancelled bool
	cancel    context.CancelFunc
	done      chan struct{}
}

func New(opts Options) *Runner {
	root := opts.Root
	if root == nil {
		root = context.Background()
	}
	return &Runner{
		root:     root,
		gate:     opts.Gate,
		stateDir: opts.StateDir,
		enabled:  opts.Enabled,
		runs:     make(map[string]*execution),
	}
}

func (r *Runner) Handle(ctx context.Context, req Request) (Response, error) {
	switch req.Action {
	case "inspect":
		return r.Inspect(ctx, req)
	case "run":
		return r.Start(req)
	case "status":
		return r.Status(req.ID, req.LogOffset)
	case "cancel":
		return r.Cancel(req.ID)
	default:
		return Response{}, fmt.Errorf("%w: unsupported action", ErrInvalid)
	}
}

func (r *Runner) Inspect(ctx context.Context, req Request) (Response, error) {
	if !r.enabled {
		return Response{ToolID: req.ToolID, Status: "failed", ErrorCode: "tools_disabled", Error: ErrDisabled.Error()}, nil
	}
	shell, timeout, err := validateScriptRequest(req, DefaultInspectTime, MaxInspectTimeout)
	if err != nil {
		return Response{}, err
	}
	execRecord := &execution{
		id:      req.ID,
		toolID:  req.ToolID,
		started: time.Now(),
		status:  "running",
		done:    make(chan struct{}),
	}
	r.execute(ctx, execRecord, shell, req.Script, req.Env, timeout)
	return execRecord.snapshot(0), nil
}

func (r *Runner) Start(req Request) (Response, error) {
	if !r.enabled {
		return Response{ID: req.ID, ToolID: req.ToolID, Status: "failed", ErrorCode: "tools_disabled", Error: ErrDisabled.Error()}, nil
	}
	if !validExecID.MatchString(req.ID) {
		return Response{}, fmt.Errorf("%w: invalid execution id", ErrInvalid)
	}
	shell, timeout, err := validateScriptRequest(req, DefaultRunTimeout, MaxRunTimeout)
	if err != nil {
		return Response{}, err
	}
	digest := requestDigest(req)

	r.mu.Lock()
	if existing := r.runs[req.ID]; existing != nil {
		if existing.digest != digest {
			r.mu.Unlock()
			return Response{}, fmt.Errorf("%w: execution id reused with different request", ErrConflict)
		}
		r.mu.Unlock()
		return existing.snapshot(req.LogOffset), nil
	}
	if r.closing || r.root.Err() != nil {
		r.mu.Unlock()
		return Response{}, fmt.Errorf("%w: agent shutting down", ErrBusy)
	}
	if r.active >= maxConcurrentRuns {
		r.mu.Unlock()
		return Response{}, fmt.Errorf("%w: too many running tools", ErrBusy)
	}
	var release func()
	if r.gate != nil {
		if req.Exclusive {
			release, err = r.gate.Acquire()
			if err != nil {
				r.mu.Unlock()
				return Response{}, fmt.Errorf("%w: %v", ErrBusy, err)
			}
		} else if r.gate.RestartPending() {
			r.mu.Unlock()
			return Response{}, fmt.Errorf("%w: %v", ErrBusy, maintenance.ErrRestartPending)
		}
	}

	execRecord := &execution{
		id:      req.ID,
		toolID:  req.ToolID,
		digest:  digest,
		started: time.Now(),
		status:  "running",
		done:    make(chan struct{}),
	}
	r.runs[req.ID] = execRecord
	r.order = append(r.order, req.ID)
	r.active++
	r.pruneLocked()
	r.wg.Add(1)
	r.mu.Unlock()

	go func() {
		defer r.wg.Done()
		if release != nil {
			defer release()
		}
		defer func() {
			r.mu.Lock()
			r.active--
			r.pruneLocked()
			r.mu.Unlock()
		}()
		slog.Info("Tool execution started", "event", "tool.start", "tool_id", req.ToolID, "execution_id", req.ID, "exclusive", req.Exclusive)
		r.execute(r.root, execRecord, shell, req.Script, req.Env, timeout)
		snap := execRecord.snapshot(0)
		slog.Info("Tool execution finished", "event", "tool.finish", "tool_id", req.ToolID, "execution_id", req.ID, "status", snap.Status, "duration_ms", snap.DurationMs)
	}()

	return execRecord.snapshot(0), nil
}

func (r *Runner) Status(id string, logOffset int) (Response, error) {
	if !validExecID.MatchString(id) {
		return Response{}, fmt.Errorf("%w: invalid execution id", ErrInvalid)
	}
	r.mu.Lock()
	execRecord := r.runs[id]
	r.mu.Unlock()
	if execRecord == nil {
		return Response{ID: id, Status: "unknown", ErrorCode: "execution_not_found", Error: "未找到该执行记录（可能 Agent 已重启）"}, nil
	}
	return execRecord.snapshot(logOffset), nil
}

func (r *Runner) Cancel(id string) (Response, error) {
	if !validExecID.MatchString(id) {
		return Response{}, fmt.Errorf("%w: invalid execution id", ErrInvalid)
	}
	r.mu.Lock()
	execRecord := r.runs[id]
	r.mu.Unlock()
	if execRecord == nil {
		return Response{ID: id, Status: "unknown", ErrorCode: "execution_not_found", Error: "未找到该执行记录"}, nil
	}
	execRecord.requestCancel()
	select {
	case <-execRecord.done:
	case <-time.After(500 * time.Millisecond):
	}
	return execRecord.snapshot(0), nil
}

// Wait stops admitting new tool executions and waits for active ones to finish.
func (r *Runner) Wait() {
	r.mu.Lock()
	r.closing = true
	active := make([]*execution, 0, len(r.runs))
	for _, e := range r.runs {
		active = append(active, e)
	}
	r.mu.Unlock()
	for _, e := range active {
		e.requestCancel()
	}
	r.wg.Wait()
}

func (r *Runner) pruneLocked() {
	if len(r.order) <= maxRetainedRuns {
		return
	}
	kept := make([]string, 0, len(r.order))
	excess := len(r.order) - maxRetainedRuns
	for _, id := range r.order {
		e := r.runs[id]
		if excess > 0 && e != nil && !e.isRunning() {
			delete(r.runs, id)
			excess--
			continue
		}
		kept = append(kept, id)
	}
	r.order = kept
}

func (r *Runner) execute(parent context.Context, e *execution, shell, script string, env map[string]string, timeout time.Duration) {
	defer close(e.done)

	execCtx, cancel := context.WithTimeout(parent, timeout)
	e.mu.Lock()
	alreadyCancelled := e.cancelled
	e.cancel = cancel
	e.mu.Unlock()
	defer cancel()
	if alreadyCancelled {
		cancel()
		e.finish("cancelled", nil, nil, "execution_cancelled", "执行已取消")
		return
	}

	resultFile, err := r.createResultFile()
	if err != nil {
		e.finish("failed", nil, nil, "result_file_failed", "无法创建临时结果文件")
		return
	}
	defer os.Remove(resultFile)

	cmd := exec.Command(shell, "-s")
	configureCmd(cmd)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(script)
	writer := &boundedWriter{exec: e}
	cmd.Stdout = writer
	cmd.Stderr = writer
	cmd.Env = buildEnv(r.stateDir, resultFile, env)

	if err := cmd.Start(); err != nil {
		slog.Warn("Tool command start failed", "event", "tool.start_failed", "tool_id", e.toolID, "cause", logging.Cause(err))
		e.finish("failed", nil, nil, "exec_start_failed", fmt.Sprintf("无法启动解释器 %s", shell))
		return
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	var timedOut bool
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		timedOut = errors.Is(execCtx.Err(), context.DeadlineExceeded)
		terminateProcessGroup(cmd)
		killTimer := time.NewTimer(gracefulKillDelay)
		select {
		case waitErr = <-waitDone:
			killTimer.Stop()
		case <-killTimer.C:
			killProcessGroup(cmd)
			waitErr = <-waitDone
		}
	}

	if errors.Is(waitErr, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 0 {
		waitErr = nil
	}

	parsedResult := readResultFile(resultFile)
	code := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			code = -1
		}
	}

	e.mu.Lock()
	wasCancelled := e.cancelled
	e.mu.Unlock()

	switch {
	case wasCancelled:
		e.finish("cancelled", &code, parsedResult, "execution_cancelled", "执行已取消")
	case timedOut:
		e.finish("timed_out", &code, parsedResult, "execution_timed_out", fmt.Sprintf("执行超时（%d 秒）", int(timeout.Seconds())))
	case waitErr != nil:
		e.finish("failed", &code, parsedResult, "non_zero_exit", fmt.Sprintf("脚本退出码 %d", code))
	default:
		e.finish("succeeded", &code, parsedResult, "", "")
	}
}

func (r *Runner) createResultFile() (string, error) {
	dir := ""
	if r.stateDir != "" {
		candidate := filepath.Join(r.stateDir, "tmp")
		if err := os.MkdirAll(candidate, 0o700); err == nil {
			dir = candidate
		}
	}
	f, err := os.CreateTemp(dir, "shion-tool-result-*.json")
	if err != nil {
		return "", err
	}
	name := f.Name()
	_ = f.Chmod(0o600)
	_ = f.Close()
	return name, nil
}

func readResultFile(path string) json.RawMessage {
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 || info.Size() > MaxResultBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return nil
	}
	return json.RawMessage(trimmed)
}

func buildEnv(stateDir, resultFile string, extra map[string]string) []string {
	envMap := map[string]string{
		"PATH":              "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG":              "C.UTF-8",
		"LC_ALL":            "C.UTF-8",
		"TERM":              "dumb",
		"SHION_RESULT_FILE": resultFile,
	}
	if stateDir != "" {
		envMap["SHION_STATE_DIR"] = stateDir
	}
	for _, key := range []string{"HOME", "USER", "LOGNAME", "TMPDIR"} {
		if val := os.Getenv(key); val != "" {
			envMap[key] = val
		}
	}
	if currentPath := os.Getenv("PATH"); currentPath != "" {
		envMap["PATH"] = currentPath + ":/usr/local/sbin:/usr/sbin:/sbin"
	}
	for k, v := range extra {
		envMap[k] = v
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out
}

func validateScriptRequest(req Request, defaultTimeout, maxTimeout int) (string, time.Duration, error) {
	if !validToolID.MatchString(req.ToolID) {
		return "", 0, fmt.Errorf("%w: invalid tool_id", ErrInvalid)
	}
	interp := req.Interpreter
	if interp == "" {
		interp = "sh"
	}
	shell, ok := allowedShells[interp]
	if !ok {
		return "", 0, fmt.Errorf("%w: unsupported interpreter", ErrInvalid)
	}
	if req.Script == "" || len(req.Script) > MaxScriptBytes || strings.ContainsRune(req.Script, 0) {
		return "", 0, fmt.Errorf("%w: invalid script body", ErrInvalid)
	}
	if !validSHA256.MatchString(req.SHA256) {
		return "", 0, fmt.Errorf("%w: invalid script sha256", ErrInvalid)
	}
	sum := sha256.Sum256([]byte(req.Script))
	if hex.EncodeToString(sum[:]) != req.SHA256 {
		return "", 0, fmt.Errorf("%w: script sha256 mismatch", ErrInvalid)
	}
	if len(req.Env) > MaxEnvVars {
		return "", 0, fmt.Errorf("%w: too many env vars", ErrInvalid)
	}
	for k, v := range req.Env {
		if !validEnvKey.MatchString(k) || len(v) > MaxEnvValueBytes || strings.ContainsRune(v, 0) {
			return "", 0, fmt.Errorf("%w: invalid env variable %q", ErrInvalid, k)
		}
	}
	timeout := req.TimeoutSeconds
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if timeout > maxTimeout {
		return "", 0, fmt.Errorf("%w: timeout exceeds limit", ErrInvalid)
	}
	return shell, time.Duration(timeout) * time.Second, nil
}

func requestDigest(req Request) [32]byte {
	req.LogOffset = 0
	raw, _ := json.Marshal(req)
	return sha256.Sum256(raw)
}

type boundedWriter struct {
	exec *execution
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	w.exec.mu.Lock()
	defer w.exec.mu.Unlock()
	w.exec.total += len(p)
	remain := MaxOutputBytes - len(w.exec.buf)
	if remain > 0 {
		if len(p) <= remain {
			w.exec.buf = append(w.exec.buf, p...)
		} else {
			w.exec.buf = append(w.exec.buf, p[:remain]...)
			w.exec.truncated = true
		}
	} else {
		w.exec.truncated = true
	}
	return len(p), nil
}

func (e *execution) isRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status == "running"
}

func (e *execution) requestCancel() {
	e.mu.Lock()
	e.cancelled = true
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (e *execution) finish(status string, code *int, result json.RawMessage, errCode, errText string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status = status
	e.exitCode = code
	e.result = result
	e.errCode = errCode
	e.errText = errText
	e.finished = time.Now()
}

func (e *execution) snapshot(offset int) Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	if offset < 0 {
		offset = 0
	}
	if offset > len(e.buf) {
		offset = len(e.buf)
	}
	end := len(e.buf)
	// Avoid splitting a multi-byte UTF-8 rune while the process is still streaming.
	if e.status == "running" && end > offset {
		slice := e.buf[offset:end]
		for trim := 1; trim <= 3 && trim <= len(slice); trim++ {
			if utf8.RuneStart(slice[len(slice)-trim]) {
				if !utf8.Valid(slice[len(slice)-trim:]) {
					end -= trim
				}
				break
			}
		}
	}
	var codeCopy *int
	if e.exitCode != nil {
		v := *e.exitCode
		codeCopy = &v
	}
	var dur time.Duration
	if e.finished.IsZero() {
		dur = time.Since(e.started)
	} else {
		dur = e.finished.Sub(e.started)
	}
	var resCopy json.RawMessage
	if len(e.result) > 0 {
		resCopy = append(json.RawMessage(nil), e.result...)
	}
	return Response{
		ID:         e.id,
		ToolID:     e.toolID,
		Status:     e.status,
		ExitCode:   codeCopy,
		Output:     string(e.buf[offset:end]),
		NextOffset: end,
		TotalBytes: e.total,
		Truncated:  e.truncated,
		Result:     resCopy,
		DurationMs: dur.Milliseconds(),
		Error:      e.errText,
		ErrorCode:  e.errCode,
	}
}
