// Package creation reads when a Windows process was created and orders that
// moment against a connection or another process. The order of a process's
// creation and its connection is read on a clock that does not jump: the
// kernel stamps each process with the interrupt time of its creation, and a
// Go time.Time taken with time.Now carries the same interrupt time as its
// monotonic reading. The wall clock decides only when one of the two
// interrupt readings is missing.
package creation

import (
	"encoding/binary"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Time is a process's creation on the wall clock and on the interrupt clock.
type Time struct {
	// Wall is the creation FILETIME, as GetProcessTimes reports it.
	Wall time.Time
	// Interrupt is the interrupt time of the creation, in 100 ns units
	// since boot. Zero when the kernel gave none.
	Interrupt uint64
}

// telemetryHead is the fixed head of PROCESS_TELEMETRY_ID_INFORMATION up to
// CreateUnbiasedInterruptTime: HeaderSize, ProcessId, ProcessStartKey,
// CreateTime, CreateInterruptTime, CreateUnbiasedInterruptTime.
const (
	telemetryCreateTimeAt      = 16
	telemetryInterruptTimeAt   = 24
	telemetryHeadSize          = 40
	telemetryFirstBufferLength = 1024
	telemetryMaxBufferLength   = 1 << 20
	statusBufferOverflow       = windows.NTStatus(0x80000005)
)

// hook changes what Of reads; only tests set it.
var hook func(pid uint32, t Time) Time

// Of reads proc's creation. The interrupt reading is kept only when the same
// kernel record repeats the creation FILETIME exactly, which shows the record
// describes this process.
func Of(proc windows.Handle) (Time, error) {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(proc, &creation, &exit, &kernel, &user); err != nil {
		return Time{}, err
	}
	t := Time{Wall: time.Unix(0, creation.Nanoseconds())}
	ft := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if it, ok := interruptCreation(proc, ft); ok {
		t.Interrupt = it
	}
	if hook != nil {
		pid, _ := windows.GetProcessId(proc)
		t = hook(pid, t)
	}
	return t, nil
}

func interruptCreation(proc windows.Handle, filetime uint64) (uint64, bool) {
	buf := make([]byte, telemetryFirstBufferLength)
	for {
		var n uint32
		err := windows.NtQueryInformationProcess(proc, windows.ProcessTelemetryIdInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &n)
		if err == nil {
			break
		}
		grow := err == windows.STATUS_INFO_LENGTH_MISMATCH || err == windows.STATUS_BUFFER_TOO_SMALL || err == statusBufferOverflow
		if !grow || int(n) <= len(buf) || n > telemetryMaxBufferLength {
			return 0, false
		}
		buf = make([]byte, n)
	}
	if binary.LittleEndian.Uint32(buf[0:]) < telemetryHeadSize {
		return 0, false
	}
	if binary.LittleEndian.Uint64(buf[telemetryCreateTimeAt:]) != filetime {
		return 0, false
	}
	it := binary.LittleEndian.Uint64(buf[telemetryInterruptTimeAt:])
	return it, it != 0
}

// After reports whether t was created after o. Both interrupt readings
// decide when both exist; otherwise the creation FILETIMEs do.
func (t Time) After(o Time) bool {
	if t.Interrupt != 0 && o.Interrupt != 0 {
		return t.Interrupt > o.Interrupt
	}
	return t.Wall.After(o.Wall)
}

// AfterConnection reports whether t was created after connectedAt. When
// connectedAt carries a monotonic reading, that reading is the interrupt time
// at the connection and decides against t.Interrupt; otherwise the wall
// clock does.
func (t Time) AfterConnection(connectedAt time.Time) bool {
	if t.Interrupt != 0 {
		if at, ok := InterruptAt(connectedAt); ok {
			return t.Interrupt > at
		}
	}
	return t.Wall.After(connectedAt)
}

var (
	kernelbase             = windows.NewLazySystemDLL("kernelbase.dll")
	procQueryInterruptTime = kernelbase.NewProc("QueryInterruptTime")
)

// sampleAttempts bounds the reads of InterruptAt; each attempt fails only
// when a clock tick lands between its two interrupt reads.
const sampleAttempts = 16

// InterruptAt converts a time.Time taken with time.Now into the interrupt
// time it was taken at, in 100 ns units since boot. Go's time.Now reads the
// interrupt time the kernel keeps in shared memory as its monotonic reading,
// and QueryInterruptTime reads the same value. A time.Now read between two
// equal QueryInterruptTime reads therefore has that interrupt time, and the
// monotonic difference to at gives at's interrupt time exactly. It reports
// false when at has no monotonic reading.
func InterruptAt(at time.Time) (uint64, bool) {
	if at.IsZero() || at.Round(0) == at {
		return 0, false
	}
	if procQueryInterruptTime.Find() != nil {
		return 0, false
	}
	for range sampleAttempts {
		var before, after uint64
		procQueryInterruptTime.Call(uintptr(unsafe.Pointer(&before)))
		now := time.Now()
		procQueryInterruptTime.Call(uintptr(unsafe.Pointer(&after)))
		if before != after {
			continue
		}
		v := int64(before) - int64(now.Sub(at)/100)
		if v <= 0 {
			return 0, false
		}
		return uint64(v), true
	}
	return 0, false
}
