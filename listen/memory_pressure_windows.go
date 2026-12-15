package listen

import (
	"log"

	"golang.org/x/sys/windows"
)

var procCreateMemoryResourceNotification = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateMemoryResourceNotification")

const (
	lowMemoryResourceNotification  = 0
	highMemoryResourceNotification = 1
)

// watchMemoryPressure follows Windows' low-memory notification: pressure
// starts when it is signalled and ends when the high-memory one is. It
// reports whether it follows them.
func watchMemoryPressure(set func(bool)) bool {
	low, _, err := procCreateMemoryResourceNotification.Call(lowMemoryResourceNotification)
	if low == 0 {
		log.Printf("listen: no low-memory notification; admission follows places only: %v", err)
		return false
	}
	high, _, err := procCreateMemoryResourceNotification.Call(highMemoryResourceNotification)
	if high == 0 {
		log.Printf("listen: no high-memory notification; admission follows places only: %v", err)
		return false
	}
	go followMemoryNotifications(windows.Handle(low), windows.Handle(high), set)
	return true
}

func followMemoryNotifications(low, high windows.Handle, set func(bool)) {
	defer pressureSource.Store(false)
	for {
		if _, err := windows.WaitForSingleObject(low, windows.INFINITE); err != nil {
			log.Printf("listen: low-memory wait failed: %v", err)
			return
		}
		set(true)
		if _, err := windows.WaitForSingleObject(high, windows.INFINITE); err != nil {
			log.Printf("listen: high-memory wait failed: %v", err)
			set(false)
			return
		}
		set(false)
	}
}
