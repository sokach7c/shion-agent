package fsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Move relocates a regular file or directory tree to dst, which must not exist.
// Within one file system it is a single rename. Across file systems the tree is
// copied and synchronized under a temporary sibling name, renamed into place, and
// only then is the source removed, so dst never appears partially written.
// Symbolic links and special files are rejected rather than followed.
func Move(src, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("move target exists: %s", dst)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return err
	}
	err := os.Rename(src, dst)
	if err == nil {
		return syncParents(src, dst)
	}
	if !errors.Is(err, syscall.EXDEV) {
		return err
	}
	staging := dst + ".moving"
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	if err := copyTree(src, staging); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	if err := os.Rename(staging, dst); err != nil {
		_ = os.RemoveAll(staging)
		return err
	}
	if err := SyncDirectory(filepath.Dir(dst)); err != nil {
		return err
	}
	return os.RemoveAll(src)
}

func syncParents(src, dst string) error {
	if err := SyncDirectory(filepath.Dir(dst)); err != nil {
		return err
	}
	return SyncDirectory(filepath.Dir(src))
}

func copyTree(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case info.Mode().IsRegular():
		return copyFile(src, dst, info.Mode().Perm())
	case info.IsDir():
		if err := os.Mkdir(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyTree(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
				return err
			}
		}
		return SyncDirectory(dst)
	default:
		return fmt.Errorf("refusing to move non-regular file %s", src)
	}
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err = io.Copy(out, in); err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	return err
}
