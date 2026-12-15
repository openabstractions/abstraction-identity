package listen

import (
	"log"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// psiWindow is the PSI trigger's window: pressure is reported when tasks
// stall on memory for psiStall within it, and ends a window after the last
// report. An unprivileged process may set only a window that is a multiple
// of two seconds.
const (
	psiWindow = 2 * time.Second
	psiStall  = 300 * time.Millisecond
)

// watchMemoryPressure follows a Linux PSI memory trigger. It reports whether
// the kernel accepted the trigger.
func watchMemoryPressure(set func(bool)) bool {
	f, err := os.OpenFile("/proc/pressure/memory", os.O_RDWR, 0)
	if err != nil {
		log.Printf("listen: no memory pressure events; admission follows places only: %v", err)
		return false
	}
	trigger := "some " + itoa(psiStall.Microseconds()) + " " + itoa(psiWindow.Microseconds())
	if _, err := f.WriteString(trigger + "\x00"); err != nil {
		f.Close()
		log.Printf("listen: memory pressure trigger refused; admission follows places only: %v", err)
		return false
	}
	go followPressureTrigger(f, set)
	return true
}

func followPressureTrigger(f *os.File, set func(bool)) {
	defer f.Close()
	defer pressureSource.Store(false)
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLPRI}}
	on := false
	for {
		wait := -1
		if on {
			wait = int(psiWindow.Milliseconds())
		}
		n, err := unix.Poll(fds, wait)
		if err == unix.EINTR {
			continue
		}
		if err != nil || fds[0].Revents&unix.POLLERR != 0 {
			log.Printf("listen: memory pressure events ended: %v", err)
			set(false)
			return
		}
		on = n > 0
		set(on)
	}
}

func itoa(v int64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + v%10)
		if v /= 10; v == 0 {
			return string(b[i:])
		}
	}
}
