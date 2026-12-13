package maintenance

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestGroupDrainsAfterCancellationAndPipeDelay(t *testing.T) {
	for _, cancelEarly := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		command := exec.Command("sh", "-c", `(trap '' TERM; sleep 20) & exit 0`)
		command.Stdout = &bytes.Buffer{}
		if cancelEarly {
			time.AfterFunc(150*time.Millisecond, cancel)
		}
		err := RunGroup(ctx, command)
		cancel()
		if cancelEarly && !errors.Is(err, context.Canceled) || !cancelEarly && !errors.Is(err, exec.ErrWaitDelay) {
			t.Fatal(cancelEarly, err)
		}
		if err := syscall.Kill(-command.Process.Pid, 0); err != syscall.ESRCH {
			t.Fatal("group still active", err)
		}
	}
}
