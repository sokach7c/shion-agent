// Package fsutil holds durable file-system helpers.
package fsutil

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var ErrReplaced = errors.New("file replaced but directory sync failed")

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
	if err := SyncDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%w: %w", ErrReplaced, err)
	}
	return nil
}

func OpenParent(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, os.ErrInvalid
	}
	parent, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, name := range strings.Split(strings.TrimPrefix(filepath.Dir(path), "/"), "/") {
		if name == "" {
			continue
		}
		fd := int(parent.Fd())
		flags := unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_RDONLY | unix.O_CLOEXEC
		next, err := unix.Openat(fd, name, flags, 0)
		if err == unix.ENOENT {
			if err = unix.Mkdirat(fd, name, 0755); err == nil || err == unix.EEXIST {
				next, err = unix.Openat(fd, name, flags, 0)
			}
		}
		parent.Close()
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(next), name)
	}
	return parent, nil
}

func WriteAt(parent *os.File, path string, data []byte, mode os.FileMode) error {
	dir := int(parent.Fd())
	temp := ".certificate-" + rand.Text()
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, temp, 0)
	file := os.NewFile(uintptr(fd), temp)
	defer file.Close()
	if _, err = file.Write(data); err != nil {
		return err
	}
	if err = file.Chmod(mode); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = unix.Renameat(dir, temp, dir, filepath.Base(path)); err != nil {
		return err
	}
	return parent.Sync()
}

func SyncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
