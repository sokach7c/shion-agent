package probe

import "golang.org/x/sys/unix"

// Linux metrics are unavailable on macOS. Keep development checks buildable
// without substituting a clock with different suspend semantics.
func bootClock() (unix.Timespec, error) {
	return unix.Timespec{}, unix.ENOTSUP
}
