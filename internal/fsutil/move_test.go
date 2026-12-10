package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTree(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "file"), []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkTree(t *testing.T, root string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "nested", "file"))
	if err != nil || string(data) != "payload" {
		t.Fatal("moved content", string(data), err)
	}
	info, err := os.Stat(filepath.Join(root, "nested", "file"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("moved permissions", info, err)
	}
}

func TestMoveRenamesAndRefusesExistingTarget(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "deep", "dst")
	writeTree(t, src)
	if err := Move(src, dst); err != nil {
		t.Fatal(err)
	}
	checkTree(t, dst)
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatal("source kept after move")
	}
	writeTree(t, src)
	if err := Move(src, dst); err == nil {
		t.Fatal("existing target overwritten")
	}
	checkTree(t, src)
}

// copyTree is the cross-file-system path; it must copy exactly and reject links.
func TestCopyTreePreservesContentAndRejectsLinks(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	writeTree(t, src)
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	checkTree(t, dst)
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(src, filepath.Join(dir, "other")); err == nil {
		t.Fatal("symbolic link copied")
	}
}
