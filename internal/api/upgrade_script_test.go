package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sokach7c/shion-agent/internal/runtimeassets"
)

type upgradeScriptEnv struct {
	root          string
	binDir        string
	lockDir       string
	systemdRunDir string
	selfBin       string
	manifestPath  string
}

func newUpgradeScriptEnv(t *testing.T, systemctlScript string, withSystemdDir bool) upgradeScriptEnv {
	t.Helper()
	root := t.TempDir()
	binDir := filepath.Join(root, "mock-bin")
	lockDir := filepath.Join(root, "run-maintenance")
	systemdRunDir := filepath.Join(root, "run-systemd")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	if withSystemdDir {
		if err := os.MkdirAll(systemdRunDir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeExe := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeExe(filepath.Join(binDir, "curl"), `#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
[[ $1 == -q && $2 == -K && $3 == - && $* != *example.invalid* ]] || exit 1
IFS= read -r url
url=${url#*\"}
url=${url%\"}
shift 3
while (($# > 0)); do
  case "$1" in
    -o) out=$2; shift 2 ;;
    *) shift ;;
  esac
done
case "$url" in
  *.sig) printf 'sig-bytes' > "$out" ;;
  *) printf '#!/usr/bin/env bash\necho new-agent-0.0.2\n' > "$out" ;;
esac
`)
	if systemctlScript != "" {
		writeExe(filepath.Join(binDir, "systemctl"), systemctlScript)
	}
	selfBin := filepath.Join(root, "shion-agent")
	writeExe(selfBin, `#!/usr/bin/env bash
set -euo pipefail
if [[ ${1:-} == "__verify-release" ]]; then
  cp -- "$2" "$6"
  exit 0
fi
if [[ ${1:-} == "__install-release" ]]; then
  cp -- "$0" "$0.previous"
  mv -- "$2" "$0"
  exit 0
fi
echo old-agent-0.0.1
`)
	manifestPath := filepath.Join(root, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte(`{"payload":"e30=","signature":"AAAA"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return upgradeScriptEnv{
		root:          root,
		binDir:        binDir,
		lockDir:       lockDir,
		systemdRunDir: systemdRunDir,
		selfBin:       selfBin,
		manifestPath:  manifestPath,
	}
}

func runUpgradeScript(t *testing.T, env upgradeScriptEnv, extraPath string, expiresAt int64) (error, []string, string) {
	t.Helper()
	readPipe, writePipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readPipe.Close()

	cmd := exec.Command(
		"bash", "-c", runtimeassets.AgentUpgrade, "shion-agent-upgrade",
		env.selfBin,
		"amd64",
		env.manifestPath,
		strconv.FormatInt(expiresAt, 10),
		"3",
	)
	cmd.Stdin = strings.NewReader("https://example.invalid/shion-agent-linux-amd64-0.0.2\nhttps://example.invalid/shion-agent-linux-amd64-0.0.2.sig\n")
	pathEnv := env.binDir + ":" + os.Getenv("PATH")
	if extraPath != "" {
		pathEnv = extraPath
	}
	cmd.Env = []string{
		"PATH=" + pathEnv,
		"SHION_MAINTENANCE_DIR=" + env.lockDir,
		"SHION_SYSTEMD_RUN_DIR=" + env.systemdRunDir,
	}
	cmd.ExtraFiles = []*os.File{writePipe}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdout = io.Discard

	runErr := cmd.Run()
	_ = writePipe.Close()
	progressBytes, err := io.ReadAll(readPipe)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(string(progressBytes)), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return runErr, lines, stderr.String()
}

func TestAgentUpgradeScriptLegacySystemdWithoutValueFlag(t *testing.T) {
	// 模拟老版 systemd（< 230）：一旦收到 --value 参数立即报错退出。
	legacySystemctl := `#!/usr/bin/env bash
for arg in "$@"; do
  if [[ $arg == "--value" ]]; then
    echo "systemctl: unrecognized option '--value'" >&2
    exit 1
  fi
done
if [[ ${1:-} == "show" && ${2:-} == "-p" ]]; then
  prop=$3
  case "$prop" in
    LoadState) echo "LoadState=not-found" ;;
    ActiveState) echo "ActiveState=inactive" ;;
    SubState) echo "SubState=dead" ;;
  esac
  exit 0
fi
exit 1
`
	env := newUpgradeScriptEnv(t, legacySystemctl, true)
	err, progress, stderr := runUpgradeScript(t, env, "", time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("upgrade failed on legacy systemd: %v (stderr=%q, progress=%v)", err, stderr, progress)
	}
	if !slices.Contains(progress, "binary_replaced") {
		t.Fatalf("expected binary_replaced stage, got %v", progress)
	}
	replaced, err := os.ReadFile(env.selfBin)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(replaced), "new-agent-0.0.2") {
		t.Fatalf("binary was not replaced: %q", string(replaced))
	}
}

func TestAgentUpgradeScriptBlocksPendingUninstall(t *testing.T) {
	pendingSystemctl := `#!/usr/bin/env bash
if [[ ${1:-} == "show" && ${2:-} == "-p" ]]; then
  case "$3" in
    LoadState) echo "LoadState=loaded" ;;
    ActiveState) echo "ActiveState=active" ;;
    SubState) echo "SubState=waiting" ;;
  esac
  exit 0
fi
exit 1
`
	env := newUpgradeScriptEnv(t, pendingSystemctl, true)
	err, progress, _ := runUpgradeScript(t, env, "", time.Now().Add(time.Hour).Unix())
	if err == nil {
		t.Fatalf("expected pending uninstall to block upgrade, progress=%v", progress)
	}
	if !slices.Contains(progress, "error:uninstall_pending") {
		t.Fatalf("expected error:uninstall_pending, got %v", progress)
	}
}

func TestAgentUpgradeScriptWorksWithoutSystemdOrFlock(t *testing.T) {
	env := newUpgradeScriptEnv(t, "", false)
	// 仅链接脚本必需的最小命令集，不提供 systemctl 和 flock。
	minimalBin := filepath.Join(env.root, "minimal-bin")
	if err := os.MkdirAll(minimalBin, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mktemp", "cp", "chmod", "mv", "rm", "mkdir", "date", "sed", "head", "bash"} {
		target, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("missing host tool %s: %v", name, err)
		}
		if err := os.Symlink(target, filepath.Join(minimalBin, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(env.binDir, "curl"), filepath.Join(minimalBin, "curl")); err != nil {
		t.Fatal(err)
	}

	err, progress, stderr := runUpgradeScript(t, env, minimalBin, time.Now().Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("upgrade failed without systemd/flock: %v (stderr=%q, progress=%v)", err, stderr, progress)
	}
	if !slices.Contains(progress, "binary_replaced") {
		t.Fatalf("expected binary_replaced, got %v", progress)
	}
}

func TestAgentUpgradeScriptExpiredAndMissingDependencyReasons(t *testing.T) {
	env := newUpgradeScriptEnv(t, "", false)
	err, progress, _ := runUpgradeScript(t, env, "", time.Now().Add(-time.Minute).Unix())
	if err == nil || !slices.Contains(progress, "error:download_expired") {
		t.Fatalf("expected error:download_expired, err=%v progress=%v", err, progress)
	}

	emptyBin := filepath.Join(env.root, "empty-bin")
	if err := os.MkdirAll(emptyBin, 0755); err != nil {
		t.Fatal(err)
	}
	err, progress, _ = runUpgradeScript(t, env, emptyBin, time.Now().Add(time.Hour).Unix())
	if err == nil || !slices.Contains(progress, "error:missing_dependency") {
		t.Fatalf("expected error:missing_dependency, err=%v progress=%v", err, progress)
	}
}

func TestSSEStreamCmdHandlesUpgradeProgressAndReason(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/upgrade", nil).WithContext(context.Background())
	recorder := httptest.NewRecorder()
	cmd := exec.Command("bash", "-c", `printf 'check_expiry\nerror:download_expired\n' >&"$1"; exit 1`, "test", "")
	cmd.Args = cmd.Args[:len(cmd.Args)-1]
	if ok := sseStreamCmd(recorder, req, cmd, "upgrade", "done"); ok {
		t.Fatal("expected failure")
	}
	body := recorder.Body.String()
	if !strings.Contains(body, `"type":"error"`) || !strings.Contains(body, `"code":"operation_failed"`) || !strings.Contains(body, `"stage":"check_expiry"`) || !strings.Contains(body, `"reason":"download_expired"`) {
		t.Fatalf("unexpected sse body: %s", body)
	}
}

func TestSSEStreamCmdRejectsUnknownDiagnostics(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/upgrade", nil)
	recorder := httptest.NewRecorder()
	cmd := exec.Command("bash", "-c", `printf 'https://s3.test/file?token=secret\nerror:password=secret\n' >&"$1"; exit 1`, "test")
	if sseStreamCmd(recorder, req, cmd, "upgrade", "done") {
		t.Fatal("expected failure")
	}
	body := recorder.Body.String()
	if strings.Contains(body, "secret") || strings.Contains(body, "s3.test") {
		t.Fatalf("unsafe SSE: %s", body)
	}
}
