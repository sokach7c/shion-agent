package runtimeassets

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildRejectsRepositoryOutputAndChecksEachScript(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(root, filepath.Join(dir, "checkout")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(root, "scripts/build.sh"), "build", "0.0.1", "--output", "checkout/rejected-build")
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(output), "必须位于仓库外") {
		t.Fatal(string(output), err)
	}
	for _, name := range []string{"scripts", "internal/runtimeassets", "xray-core/reality"} {
		if err := os.MkdirAll(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"scripts/build.sh", "internal/runtimeassets/agent-upgrade.sh", "internal/runtimeassets/agent-uninstall.sh", "xray-core/go.mod", "xray-core/reality/go.mod"} {
		var content []byte
		if strings.HasSuffix(name, "uninstall.sh") {
			content = []byte("if then")
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check, err := os.ReadFile(filepath.Join(root, "scripts/check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "scripts/check.sh")
	if err := os.WriteFile(path, check, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("bash", path, "--release").CombinedOutput(); err == nil || !strings.Contains(string(output), "agent-uninstall.sh: line 1") {
		t.Fatal(string(output), err)
	}
}
