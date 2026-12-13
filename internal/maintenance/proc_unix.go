//go:build unix

package maintenance

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"
)

func RunGroup(ctx context.Context, cmd *exec.Cmd) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	group := -cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		_ = syscall.Kill(group, syscall.SIGKILL)
		err = errors.Join(ctx.Err(), <-done)
	}
	for deadline := time.Now().Add(3 * time.Second); ; {
		killErr := syscall.Kill(group, syscall.SIGKILL)
		if killErr == syscall.ESRCH {
			return err
		}
		if time.Now().After(deadline) {
			return errors.Join(err, killErr, errors.New("process group did not exit"))
		}
		time.Sleep(10 * time.Millisecond)
	}
}
