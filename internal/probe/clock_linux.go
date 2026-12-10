package probe

import "golang.org/x/sys/unix"

func bootClock() (unix.Timespec, error) {
	var clock unix.Timespec
	err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock)
	return clock, err
}
