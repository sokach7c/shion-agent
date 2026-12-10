package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sokach7c/shion-agent/internal/runtimeassets"
)

func TestUninstallScriptSyntaxAndSandbox(t *testing.T) {
	root := t.TempDir()
	rawPath := filepath.Join(root, "agent-uninstall.sh")
	if err := os.WriteFile(rawPath, []byte(runtimeassets.AgentUninstall), 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("bash", "-n", rawPath).CombinedOutput(); err != nil {
		t.Fatalf("bash -n agent-uninstall.sh failed: %v\n%s", err, out)
	}

	binDir := filepath.Join(root, "fakebin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	writeExe := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte(content), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeExe("uname", "#!/usr/bin/env bash\necho Linux\n")
	writeExe("systemctl", "#!/usr/bin/env bash\nexit 0\n")
	writeExe("sleep", "#!/usr/bin/env bash\nexit 0\n")

	mustMkdir := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, rel), 0755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, rel)
		mustMkdir(filepath.Dir(rel))
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("usr/local/bin/shion-agent", "bin")
	mustWrite("etc/shion-agent/config.yml", "token: x\n")
	mustMkdir("var/lib/shion-agent")
	mustMkdir("var/log/shion-agent")
	mustWrite("etc/systemd/system/shion-agent.service", "[Unit]\n")

	patched := runtimeassets.AgentUninstall
	replacements := [][2]string{
		{`[[ "${EUID:-$(id -u)}" -eq 0 ]]`, "true"},
		{"/run/shion-agent-maintenance", filepath.Join(root, "run/shion-agent-maintenance")},
		{"/etc/systemd/system", filepath.Join(root, "etc/systemd/system")},
		{"/etc/shion-agent", filepath.Join(root, "etc/shion-agent")},
		{"/var/lib/shion-agent", filepath.Join(root, "var/lib/shion-agent")},
		{"/var/log/shion-agent", filepath.Join(root, "var/log/shion-agent")},
		{"/usr/local/bin/shion-agent", filepath.Join(root, "usr/local/bin/shion-agent")},
	}
	for _, r := range replacements {
		patched = strings.ReplaceAll(patched, r[0], r[1])
	}
	sandboxScript := filepath.Join(root, "agent-uninstall-sandbox.sh")
	if err := os.WriteFile(sandboxScript, []byte(patched), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", sandboxScript, "--wait")
	cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sandbox uninstall failed: %v\n%s", err, out)
	}
	for _, removed := range []string{
		"usr/local/bin/shion-agent",
		"etc/shion-agent",
		"var/lib/shion-agent",
		"var/log/shion-agent",
		"etc/systemd/system/shion-agent.service",
	} {
		if _, err := os.Stat(filepath.Join(root, removed)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be removed, stat err=%v", removed, err)
		}
	}
}
