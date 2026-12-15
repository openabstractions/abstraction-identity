package listen

import (
	"context"
	"runtime"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// serveAdmitted serves single exchanges on l, one handler per connection
// under slots, as a host does; handle answers each call.
func serveAdmitted(ctx context.Context, l Listener, slots CallAdmission, handle func(*FramedCall) []byte) {
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			release, admitted := slots.Take(c)
			if !admitted {
				continue
			}
			go func() {
				defer release()
				k, err := ReceiveFramed(ctx, c, identity.Need{}, 1<<20)
				if err != nil {
					return
				}
				defer k.Close()
				//unchecked: the caller's result shows a failed reply
				k.Reply(handle(k))
			}()
		}
	}()
}

// A whole request that finds the host's one place held waits, and runs once
// the place frees.
func TestFullPoolRequestWaitsThenRuns(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	free := make(chan struct{})
	holding := make(chan struct{}, 1)
	serveAdmitted(ctx, l, NewCallAdmission(1), func(k *FramedCall) []byte {
		if string(k.Frame) == "hold" {
			holding <- struct{}{}
			<-free
		}
		return k.Frame
	})
	client := FrameClient{Endpoint: endpoint, noChannel: true}
	held := make(chan error, 1)
	go func() {
		_, err := client.ExchangeFrameContext(ctx, []byte("hold"))
		held <- err
	}()
	<-holding
	waited := make(chan string, 1)
	go func() {
		reply, err := client.ExchangeFrameContext(ctx, []byte("next"))
		if err != nil {
			reply = []byte(err.Error())
		}
		waited <- string(reply)
	}()
	waitLine(t, ctx, nil)
	select {
	case got := <-waited:
		t.Fatalf("the waiting request ran beside a held place: %q", got)
	default:
	}
	close(free)
	if got := <-waited; got != "next" {
		t.Fatalf("the waiting request answered %q", got)
	}
	if err := <-held; err != nil {
		t.Fatal(err)
	}
}

// A receiver that stops while a request waits for a place answers it
// unavailable, detail stopping.
func TestStoppingReceiverAnswersStopping(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	life, stop := context.WithCancel(context.Background())
	defer stop()
	end, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	holding := make(chan struct{}, 1)
	serveAdmitted(life, l, NewCallAdmission(1), func(k *FramedCall) []byte {
		holding <- struct{}{}
		<-end.Done()
		return nil
	})
	client := FrameClient{Endpoint: endpoint, noChannel: true}
	go func() {
		//unchecked: the held call ends with the test
		client.ExchangeFrameContext(end, []byte(`{"version":1,"service":"s","method":"hold"}`))
	}()
	<-holding
	answered := make(chan string, 1)
	go func() {
		reply, err := client.ExchangeFrameContext(end, []byte(`{"version":1,"service":"abstraction.test/wait@1","method":"Next"}`))
		if err != nil {
			reply = []byte(err.Error())
		}
		answered <- string(reply)
	}()
	waitLine(t, end, nil)
	stop()
	got := <-answered
	if !strings.Contains(got, `"unavailable"`) || !strings.Contains(got, `"stopping"`) || !strings.Contains(got, "abstraction.test/wait@1") {
		t.Fatalf("the waiting request answered %q", got)
	}
}

// waitLine waits until some admission's line holds a request.
func waitLine(t *testing.T, ctx context.Context, _ CallAdmission) {
	t.Helper()
	for {
		found := false
		admissionLines.Range(func(_, v any) bool {
			l := v.(*placeLine)
			l.mu.Lock()
			found = found || len(l.waiting) > 0
			l.mu.Unlock()
			return !found
		})
		if found {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("no request reached the line")
		default:
			runtime.Gosched()
		}
	}
}

// Under memory pressure whole requests wait in the line. When it ends, the
// place goes to the caller holding the fewest call bytes, and each caller's
// requests go in arrival order.
func TestPressureLineIsFair(t *testing.T) {
	gate := NewCallAdmission(4)
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	waiting := func() (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }
	heavy := int64(DefaultMaxFrame) + 1
	underPressure()
	setMemoryPressure(true)
	defer setMemoryPressure(false)
	// The first heavy call runs: nothing from the line is running.
	firstConn := &testConn{}
	first, _ := gate.TakePlace(firstConn)
	if err := claimPlace(waiting, firstConn, appA, heavy); err != nil {
		t.Fatal(err)
	}
	order := make(chan string, 3)
	queued := 0
	claim := func(name string, caller RequestCaller, size int64) {
		conn := &testConn{}
		p, _ := gate.TakePlace(conn)
		go func() {
			if err := claimPlace(waiting, conn, caller, size); err != nil {
				order <- err.Error()
				return
			}
			order <- name
			p.Release()
		}()
		queued++
		waitWaiting(t, ctx, gate, queued)
	}
	claim("a1", appA, heavy)
	claim("a2", appA, heavy)
	claim("b1", appB, heavy)
	select {
	case got := <-order:
		t.Fatalf("%s ran beside a heavy call under memory pressure", got)
	default:
	}
	first.Release()
	for _, want := range []string{"b1", "a1", "a2"} {
		if got := <-order; got != want {
			t.Fatalf("place went to %s, want %s", got, want)
		}
	}
}

// waitWaiting waits until gate's line holds n requests.
func waitWaiting(t *testing.T, ctx context.Context, gate CallAdmission, n int) {
	t.Helper()
	l := gate.line()
	for {
		l.mu.Lock()
		got := len(l.waiting)
		l.mu.Unlock()
		if got >= n {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("the request did not reach the line")
		default:
			runtime.Gosched()
		}
	}
}


// Under steady memory pressure a small call from another caller runs at once,
// a heavy call waits while another heavy call admitted from the line runs, and
// the line still moves though the pressure never ends.
func TestPressureLetsSmallCallsAndTheHeadRun(t *testing.T) {
	gate := NewCallAdmission(8)
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	underPressure()
	setMemoryPressure(true)
	defer setMemoryPressure(false)
	waiting := func() (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }
	heavy := int64(DefaultMaxFrame) + 1
	claim := func(caller RequestCaller, size int64) (*Place, <-chan error) {
		conn := &testConn{}
		p, _ := gate.TakePlace(conn)
		done := make(chan error, 1)
		go func() { done <- claimPlace(waiting, conn, caller, size) }()
		return p, done
	}
	first, firstRan := claim(appA, heavy)
	if err := <-firstRan; err != nil {
		t.Fatalf("the line's head did not run under pressure: %v", err)
	}
	second, secondRan := claim(appA, heavy)
	waitWaiting(t, ctx, gate, 1)
	small, smallRan := claim(appB, 1)
	if err := <-smallRan; err != nil {
		t.Fatalf("a small call waited under pressure: %v", err)
	}
	small.Release()
	select {
	case <-secondRan:
		t.Fatal("a heavy call ran beside another one under pressure")
	default:
	}
	first.Release()
	if err := <-secondRan; err != nil {
		t.Fatalf("the line stood still under pressure: %v", err)
	}
	second.Release()
}

// A caller that closes while its request waits in a full line is never
// dispatched, even once a place frees.
func TestCallerCloseInTheLineIsNeverDispatched(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	free := make(chan struct{})
	holding := make(chan struct{}, 1)
	ran := make(chan string, 4)
	serveAdmitted(ctx, l, NewCallAdmission(1), func(k *FramedCall) []byte {
		ran <- string(k.Frame)
		if string(k.Frame) == "hold" {
			holding <- struct{}{}
			<-free
		}
		return k.Frame
	})
	client := FrameClient{Endpoint: endpoint, noChannel: true}
	go func() {
		//unchecked: the held call answers once the test frees it
		client.ExchangeFrameContext(ctx, []byte("hold"))
	}()
	<-holding
	<-ran
	call, leave := context.WithCancel(ctx)
	left := make(chan struct{})
	go func() {
		defer close(left)
		//unchecked: the caller leaves; its own error is the cut
		client.ExchangeFrameContext(call, []byte("gone"))
	}()
	waitLine(t, ctx, nil)
	leave()
	<-left
	// The line lets the request go once it sees the close.
	for {
		found := false
		admissionLines.Range(func(_, v any) bool {
			l := v.(*placeLine)
			l.mu.Lock()
			found = found || len(l.waiting) > 0
			l.mu.Unlock()
			return !found
		})
		if !found {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the closed caller's request stayed in the line")
		default:
			runtime.Gosched()
		}
	}
	close(free)
	if reply, err := client.ExchangeFrameContext(ctx, []byte("after")); err != nil || string(reply) != "after" {
		t.Fatalf("the next call: %q %v", reply, err)
	}
	for len(ran) > 0 {
		if got := <-ran; got == "gone" {
			t.Fatal("a request whose caller closed was dispatched")
		}
	}
}
