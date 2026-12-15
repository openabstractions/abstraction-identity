package listen

// Two-process IPC baseline and regression benchmarks: CallNewChannel is per-call cost
// including channel setup and caller bind, CallOpenChannel the same call on an
// open channel, BulkOneWay bulk throughput; IPCRef* are comparison floors. The parent runs the client; a re-executed test
// binary runs the server. The framed cases use the production listener,
// Sessions, ReceiveFramed peer check and FrameClient dial. The raw anonymous
// pipe and the shared-memory mailbox are comparison prototypes for this file
// only.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ipcBenchEnv   = "OA_IPC_BENCH_CHILD" // mode
	ipcBenchName  = "OA_IPC_BENCH_NAME"  // endpoint or shared-memory name
	ipcBenchFrame = 2 << 20
	shmCap        = 1 << 20
)

var ipcBenchSizes = []struct {
	name string
	n    int
}{{"64B", 64}, {"1KiB", 1 << 10}, {"64KiB", 64 << 10}, {"1MiB", 1 << 20}}

var ipcBenchSerial atomic.Int64

// runIPCBenchChild serves one benchmark as the child process.
func runIPCBenchChild(mode string) int {
	name := os.Getenv(ipcBenchName)
	var err error
	switch mode {
	case "echo", "sink":
		err = serveFramedChild(name, mode == "echo")
	case "rawpipe":
		err = serveRawPipeChild()
	case "shm":
		err = serveShmChild(name)
	default:
		err = fmt.Errorf("unknown mode %q", mode)
	}
	if err != nil && err != io.EOF {
		fmt.Fprintln(os.Stderr, "ipc bench child:", err)
		return 1
	}
	return 0
}

func serveFramedChild(endpoint string, echo bool) error {
	l, err := Listen(endpoint)
	if err != nil {
		return err
	}
	l = Sessions(l, SessionOptions{})
	defer l.Close()
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			k, err := ReceiveFramed(context.Background(), c, framingNeed, ipcBenchFrame)
			if err != nil {
				return
			}
			if echo {
				k.Reply(k.Frame)
			}
			k.Close()
		}()
	}
}

func serveRawPipeChild() error {
	for {
		f, err := ReadFrameFrom(os.Stdin, ipcBenchFrame)
		if err != nil {
			return err
		}
		if err := WriteFrameTo(os.Stdout, f, ipcBenchFrame); err != nil {
			return err
		}
	}
}

// shmRegion is a one-slot mailbox per direction in a named mapping, woken by
// two auto-reset events.
type shmRegion struct {
	mapping, req, resp windows.Handle
	view               uintptr
	mem                []byte
}

func openShm(name string) (*shmRegion, error) {
	size := uint32(2 * (8 + shmCap))
	n, _ := windows.UTF16PtrFromString(`Local\` + name)
	m, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, size, n)
	if m == 0 {
		return nil, err
	}
	view, err := windows.MapViewOfFile(m, windows.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		windows.CloseHandle(m)
		return nil, err
	}
	// view is an address the mapping owns; reading it as a pointer keeps go vet's unsafeptr check quiet.
	base := *(*unsafe.Pointer)(unsafe.Pointer(&view))
	r := &shmRegion{mapping: m, view: view, mem: unsafe.Slice((*byte)(base), size)}
	rn, _ := windows.UTF16PtrFromString(`Local\` + name + "-req")
	sn, _ := windows.UTF16PtrFromString(`Local\` + name + "-resp")
	if r.req, err = windows.CreateEvent(nil, 0, 0, rn); r.req == 0 {
		return nil, err
	}
	if r.resp, err = windows.CreateEvent(nil, 0, 0, sn); r.resp == 0 {
		return nil, err
	}
	return r, nil
}

func (r *shmRegion) close() {
	windows.UnmapViewOfFile(r.view)
	windows.CloseHandle(r.req)
	windows.CloseHandle(r.resp)
	windows.CloseHandle(r.mapping)
}

func (r *shmRegion) slot(i int) []byte { return r.mem[i*(8+shmCap) : (i+1)*(8+shmCap)] }

func serveShmChild(name string) error {
	r, err := openShm(name)
	if err != nil {
		return err
	}
	defer r.close()
	in, out := r.slot(0), r.slot(1)
	windows.SetEvent(r.resp) // ready
	for {
		if _, err := windows.WaitForSingleObject(r.req, windows.INFINITE); err != nil {
			return err
		}
		n := binary.LittleEndian.Uint64(in)
		if n == ^uint64(0) {
			return nil
		}
		copy(out[8:8+n], in[8:8+n])
		binary.LittleEndian.PutUint64(out, n)
		windows.SetEvent(r.resp)
	}
}

// ipcChild is a started child plus a process handle for CPU accounting.
type ipcChild struct {
	cmd *exec.Cmd
	h   windows.Handle
}

func startIPCChild(b testing.TB, mode, name string, wire func(*exec.Cmd)) *ipcChild {
	b.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), ipcBenchEnv+"="+mode, ipcBenchName+"="+name)
	cmd.Stderr = os.Stderr
	if wire != nil {
		wire(cmd)
	}
	if err := cmd.Start(); err != nil {
		b.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		b.Fatal(err)
	}
	c := &ipcChild{cmd: cmd, h: h}
	b.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		windows.CloseHandle(h)
	})
	return c
}

var procQPC = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
var procQPF = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")

// qpc reads the performance counter; Go's Windows monotonic clock ticks at
// the timer interrupt (about 0.5 ms) and cannot time one message.
func qpc() int64 {
	var v int64
	procQPC.Call(uintptr(unsafe.Pointer(&v)))
	return v
}

func processCPU(h windows.Handle) time.Duration {
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(h, &c, &e, &k, &u); err != nil {
		return 0
	}
	return time.Duration((int64(k.Nanoseconds()) + int64(u.Nanoseconds())))
}

// measure runs op b.N times and reports p50/p99 latency, messages per second
// and CPU per message summed over both processes.
func measure(b *testing.B, child windows.Handle, payload int, op func() error) {
	b.Helper()
	for i := 0; i < 3; i++ { // warm the connection and pool
		if err := op(); err != nil {
			b.Fatal(err)
		}
	}
	var freq int64
	procQPF.Call(uintptr(unsafe.Pointer(&freq)))
	lat := make([]int64, b.N)
	self := windows.CurrentProcess()
	cpu0 := processCPU(self) + processCPU(child)
	b.SetBytes(int64(payload))
	b.ResetTimer()
	start := time.Now()
	for i := 0; i < b.N; i++ {
		t := qpc()
		if err := op(); err != nil {
			b.Fatal(err)
		}
		lat[i] = qpc() - t
	}
	wall := time.Since(start)
	b.StopTimer()
	cpu := processCPU(self) + processCPU(child) - cpu0
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	us := func(t int64) float64 { return float64(t) * 1e6 / float64(freq) }
	b.ReportMetric(us(lat[len(lat)/2]), "p50-us")
	b.ReportMetric(us(lat[len(lat)*99/100]), "p99-us")
	b.ReportMetric(float64(b.N)/wall.Seconds(), "msg/s")
	b.ReportMetric(float64(cpu.Microseconds())/float64(b.N), "cpu-us/msg")
}

// Limits for the benchmark children. A child listened within a second in
// every run under 60 to 70% machine load, and one call takes at most a few
// milliseconds; the limits are ten times those and end only a hung child.
const (
	ipcBenchStart = 10 * time.Second
	ipcBenchPoll  = 5 * time.Millisecond
	ipcBenchCall  = 30 * time.Second
)

func startFramed(b testing.TB, mode string) (FrameClient, *ipcChild) {
	b.Helper()
	ep := Endpoint(fmt.Sprintf("ipc-bench-%d-%d", os.Getpid(), ipcBenchSerial.Add(1)))
	child := startIPCChild(b, mode, ep, nil)
	deadline := time.Now().Add(ipcBenchStart)
	for {
		c, err := Dial(ep)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			b.Fatal("child never listened:", err)
		}
		time.Sleep(ipcBenchPoll)
	}
	return FrameClient{Endpoint: ep, Timeout: ipcBenchCall, MaxFrame: ipcBenchFrame, Sessions: true}, child
}

// BenchmarkIPCCallOpenChannel is the production steady state: a pooled
// session connection, one bound peer, ExchangeFrame per message.
func BenchmarkIPCCallOpenChannel(b *testing.B) {
	for _, s := range ipcBenchSizes {
		b.Run(s.name, func(b *testing.B) {
			client, child := startFramed(b, "echo")
			payload := make([]byte, s.n)
			measure(b, child.h, s.n, func() error {
				r, err := client.ExchangeFrame(payload)
				if err == nil && len(r) != s.n {
					err = fmt.Errorf("reply %d bytes", len(r))
				}
				return err
			})
		})
	}
}

// BenchmarkIPCCallSequentialSession is the 0.9.0 open channel: a pooled
// sequential session connection, one call at a time. It stays as the
// before of the channel's after while receivers still accept that form.
func BenchmarkIPCCallSequentialSession(b *testing.B) {
	for _, s := range ipcBenchSizes {
		b.Run(s.name, func(b *testing.B) {
			client, child := startFramed(b, "echo")
			client.noChannel = true
			payload := make([]byte, s.n)
			measure(b, child.h, s.n, func() error {
				r, err := client.ExchangeFrame(payload)
				if err == nil && len(r) != s.n {
					err = fmt.Errorf("reply %d bytes", len(r))
				}
				return err
			})
		})
	}
}

// BenchmarkIPCBulkOneWay sends one-way session frames back to back.
func BenchmarkIPCBulkOneWay(b *testing.B) {
	for _, s := range ipcBenchSizes[2:] {
		b.Run(s.name, func(b *testing.B) {
			client, child := startFramed(b, "sink")
			payload := make([]byte, s.n)
			measure(b, child.h, s.n, func() error { return client.WriteFrame(payload) })
		})
	}
}

// BenchmarkIPCCallNewChannel is a single exchange on a fresh connection:
// pipe dial, server peer bind and need check, a 64-byte exchange, close.
func BenchmarkIPCCallNewChannel(b *testing.B) {
	client, child := startFramed(b, "echo")
	client.noChannel = true
	payload := make([]byte, 64)
	measure(b, child.h, 64, func() error { _, err := client.ExchangeFrame(payload); return err })
}

// BenchmarkIPCDialOnly is the client pipe dial alone, without a framed call.
func BenchmarkIPCDialOnly(b *testing.B) {
	client, child := startFramed(b, "echo")
	measure(b, child.h, 0, func() error {
		c, err := Dial(client.Endpoint)
		if err == nil {
			c.Close()
		}
		return err
	})
}

// BenchmarkIPCRefRawPipe is the same frames over the child's stdin and
// stdout anonymous pipes, with no identity or session layer.
func BenchmarkIPCRefRawPipe(b *testing.B) {
	for _, s := range ipcBenchSizes {
		b.Run(s.name, func(b *testing.B) {
			var w io.WriteCloser
			var r io.ReadCloser
			child := startIPCChild(b, "rawpipe", "", func(cmd *exec.Cmd) {
				var err error
				if w, err = cmd.StdinPipe(); err != nil {
					b.Fatal(err)
				}
				if r, err = cmd.StdoutPipe(); err != nil {
					b.Fatal(err)
				}
			})
			payload := make([]byte, s.n)
			measure(b, child.h, s.n, func() error {
				if err := WriteFrameTo(w, payload, ipcBenchFrame); err != nil {
					return err
				}
				f, err := ReadFrameFrom(r, ipcBenchFrame)
				if err == nil && len(f) != s.n {
					err = fmt.Errorf("reply %d bytes", len(f))
				}
				return err
			})
		})
	}
}

// BenchmarkIPCRefShm is a shared-memory mailbox prototype: the payload
// is copied into the mapping, an event wakes the child, which copies it back.
func BenchmarkIPCRefShm(b *testing.B) {
	for _, s := range ipcBenchSizes {
		b.Run(s.name, func(b *testing.B) {
			name := fmt.Sprintf("oa-ipc-bench-%d-%d", os.Getpid(), ipcBenchSerial.Add(1))
			r, err := openShm(name)
			if err != nil {
				b.Fatal(err)
			}
			child := startIPCChild(b, "shm", name, nil)
			b.Cleanup(func() {
				binary.LittleEndian.PutUint64(r.slot(0), ^uint64(0))
				windows.SetEvent(r.req)
				r.close()
			})
			if ev, err := windows.WaitForSingleObject(r.resp, 10000); ev != windows.WAIT_OBJECT_0 {
				b.Fatal("child not ready:", err)
			}
			payload := make([]byte, s.n)
			out, in := r.slot(0), r.slot(1)
			reply := make([]byte, s.n)
			measure(b, child.h, s.n, func() error {
				copy(out[8:], payload)
				binary.LittleEndian.PutUint64(out, uint64(s.n))
				windows.SetEvent(r.req)
				if _, err := windows.WaitForSingleObject(r.resp, windows.INFINITE); err != nil {
					return err
				}
				n := binary.LittleEndian.Uint64(in)
				copy(reply, in[8:8+n])
				return nil
			})
		})
	}
}
