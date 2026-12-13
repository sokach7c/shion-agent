package selfupdate

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/sokach7c/shion-agent/internal/fsutil"
)

func Pending(binary string) (string, error) {
	data, err := os.ReadFile(binary + ".upgrade-pending")
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return "", errors.New("invalid upgrade marker")
	}
	return string(data), nil
}

func Install(binary, staged string) error {
	if filepath.Dir(binary) != filepath.Dir(staged) {
		return errors.New("invalid staging directory")
	}
	file, err := os.Open(staged)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	if token, err := Pending(binary); err != nil || token != "" {
		return errors.Join(errors.New("upgrade pending"), err)
	}
	backup, token := binary+".previous", rand.Text()
	link := backup + "." + token
	if err := os.Link(binary, link); err != nil {
		return err
	}
	defer os.Remove(link)
	if err := os.Rename(link, backup); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(binary+".upgrade-pending", ".upgrade-*", []byte(token), 0600); err != nil {
		if errors.Is(err, fsutil.ErrReplaced) {
			return errors.Join(err, Finish(binary, token, true))
		}
		return errors.Join(err, os.Remove(backup))
	}
	if err = os.Rename(staged, binary); err == nil {
		err = fsutil.SyncDirectory(filepath.Dir(binary))
	}
	if err != nil {
		return errors.Join(err, Finish(binary, token, true))
	}
	return nil
}

func Finish(binary, token string, rollback bool) error {
	marker, backup := binary+".upgrade-pending", binary+".previous"
	lock, err := os.Open(marker)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	current, err := Pending(binary)
	if err != nil {
		return err
	}
	if token == "" || current != token {
		return errors.New("upgrade identity changed")
	}
	if rollback {
		restore := binary + ".restore." + rand.Text()
		if err := os.Link(backup, restore); err != nil {
			return err
		}
		defer os.Remove(restore)
		if err := os.Rename(restore, binary); err != nil {
			return err
		}
		if err := fsutil.SyncDirectory(filepath.Dir(binary)); err != nil {
			return err
		}
	}
	if err := os.Remove(marker); err != nil {
		return err
	}
	if err := fsutil.SyncDirectory(filepath.Dir(binary)); err != nil {
		return err
	}
	if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
		return err
	}
	return fsutil.SyncDirectory(filepath.Dir(binary))
}
