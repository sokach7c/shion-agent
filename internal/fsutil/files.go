// Package fsutil holds durable file-system helpers.
package fsutil

import (
	"os"
	"path/filepath"
)

// WriteAtomic replaces a file only after its contents have been synchronized.
// Callers retain ownership of path validation, directory permissions and locks.
// A directory sync error can occur after rename; it must not trigger an automatic replay.
func WriteAtomic(path, pattern string, data []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err = file.Chmod(mode); err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return err
	}
	return SyncDirectory(filepath.Dir(path))
}

func SyncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
