package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/maintenance"
)

func digest(script string) string {
	sum := sha256.Sum256([]byte(script))
	return hex.EncodeToString(sum[:])
}

func TestInspectSharesCapacityAndDrainsBeforeShutdown(t *testing.T) {
	gate := &maintenance.Gate{}
	runner := New(Options{StateDir: t.TempDir(), Gate: gate, Enabled: true})
	request := Request{ToolID: "inspect", Script: "sleep 15", SHA256: digest("sleep 15")}
	finished := make(chan Response, maxConcurrentRuns)
	for range maxConcurrentRuns {
		go func() { result, _ := runner.Inspect(t.Context(), request); finished <- result }()
	}
	for deadline := time.Now().Add(3 * time.Second); ; {
		runner.mu.Lock()
		full := len(runner.active) == maxConcurrentRuns
		runner.mu.Unlock()
		if full {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inspect not counted")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := runner.Inspect(t.Context(), request); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	runner.Wait()
	for range maxConcurrentRuns {
		if result := <-finished; result.Status != "cancelled" {
			t.Fatal(result)
		}
	}
	if _, err := runner.Inspect(t.Context(), request); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	gate.RequestRestart()
	other := New(Options{StateDir: t.TempDir(), Gate: gate, Enabled: true})
	if _, err := other.Inspect(t.Context(), request); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
}

func TestInspectResultFileAndValidation(t *testing.T) {
	r := New(Options{StateDir: t.TempDir(), Enabled: true})
	script := `echo "checking"
printf '{"ok":true,"val":"%s"}\n' "$SHION_PARAM_MODE" > "$SHION_RESULT_FILE"
`
	res, err := r.Inspect(context.Background(), Request{
		Action:      "inspect",
		ToolID:      "bbr",
		Interpreter: "sh",
		Script:      script,
		SHA256:      digest(script),
		Env:         map[string]string{"SHION_PARAM_MODE": "bbr_tuned"},
	})
	if err != nil {
		t.Fatalf("inspect failed: %v", err)
	}
	if res.Status != "succeeded" || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("unexpected response: %+v", res)
	}
	if !strings.Contains(res.Output, "checking") {
		t.Fatalf("expected stdout, got %q", res.Output)
	}
	var payload map[string]any
	if err := json.Unmarshal(res.Result, &payload); err != nil || payload["ok"] != true || payload["val"] != "bbr_tuned" {
		t.Fatalf("unexpected structured result: %s (%v)", string(res.Result), err)
	}

	// Bad SHA256 must be rejected.
	if _, err := r.Inspect(context.Background(), Request{
		Action: "inspect",
		ToolID: "bbr",
		Script: script,
		SHA256: strings.Repeat("0", 64),
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on sha mismatch, got %v", err)
	}

	// Disallowed env var must be rejected.
	if _, err := r.Inspect(context.Background(), Request{
		Action: "inspect",
		ToolID: "bbr",
		Script: script,
		SHA256: digest(script),
		Env:    map[string]string{"LD_PRELOAD": "/tmp/evil.so"},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on disallowed env key, got %v", err)
	}
}

func TestRunIncrementalLogsAndCancel(t *testing.T) {
	gate := &maintenance.Gate{}
	r := New(Options{StateDir: t.TempDir(), Gate: gate, Enabled: true})
	defer r.Wait()

	script := `echo "line-1"
sleep 0.2
echo "line-2"
printf '{"done":true}\n' > "$SHION_RESULT_FILE"
`
	startRes, err := r.Start(Request{
		ID:        "1001",
		Action:    "run",
		ToolID:    "diag",
		Script:    script,
		SHA256:    digest(script),
		Exclusive: true,
	})
	if err != nil {
		t.Fatalf("start failed: %v", err)
	}
	if startRes.Status != "running" && startRes.Status != "succeeded" {
		t.Fatalf("unexpected start status: %+v", startRes)
	}

	// Poll incrementally until done.
	var collected strings.Builder
	offset := 0
	var final Response
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s, err := r.Status("1001", offset)
		if err != nil {
			t.Fatalf("status failed: %v", err)
		}
		collected.WriteString(s.Output)
		offset = s.NextOffset
		final = s
		if s.Status != "running" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if final.Status != "succeeded" {
		t.Fatalf("expected succeeded, got %+v", final)
	}
	if !strings.Contains(collected.String(), "line-1") || !strings.Contains(collected.String(), "line-2") {
		t.Fatalf("incomplete incremental output: %q", collected.String())
	}

	// Test cancelling a long-running script.
	sleepScript := `echo "started"; sleep 30`
	if _, err := r.Start(Request{
		ID:     "1002",
		Action: "run",
		ToolID: "diag",
		Script: sleepScript,
		SHA256: digest(sleepScript),
	}); err != nil {
		t.Fatalf("start sleep script failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	cancelled, err := r.Cancel("1002")
	if err != nil {
		t.Fatalf("cancel failed: %v", err)
	}
	if cancelled.Status != "cancelled" {
		t.Fatalf("expected cancelled status, got %+v", cancelled)
	}
}

func TestDisabledRunnerAndTimeout(t *testing.T) {
	disabled := New(Options{StateDir: t.TempDir(), Enabled: false})
	res, err := disabled.Inspect(context.Background(), Request{
		Action: "inspect",
		ToolID: "bbr",
		Script: "echo hi",
		SHA256: digest("echo hi"),
	})
	if err != nil || res.Status != "failed" || res.ErrorCode != "tools_disabled" {
		t.Fatalf("expected tools_disabled, got %+v err=%v", res, err)
	}

	r := New(Options{StateDir: t.TempDir(), Enabled: true})
	slow := `sleep 5`
	out, err := r.Inspect(context.Background(), Request{
		Action:         "inspect",
		ToolID:         "diag",
		Script:         slow,
		SHA256:         digest(slow),
		TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatalf("inspect timeout returned error: %v", err)
	}
	if out.Status != "timed_out" {
		t.Fatalf("expected timed_out, got %+v", out)
	}
}
