package listen

import (
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
)

// TestPipeEndsReadWhileTheyWrite reads and writes both ends of one pipe
// from Listen, Accept and Dial at the same time. Run it with -race.
func TestPipeEndsReadWhileTheyWrite(t *testing.T) {
	name := fmt.Sprintf(`\\.\pipe\openabstractions-test-%d-%s`, os.Getpid(), t.Name())
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan Conn, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			t.Error(err)
		}
		accepted <- c
	}()
	client, err := Dial(name)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server Conn
	select {
	case server = <-accepted:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if server == nil {
		t.FailNow()
	}
	defer server.Close()
	const frames = 64
	frame := []byte("one frame of the pipe test")
	var wg sync.WaitGroup
	for _, end := range []io.ReadWriter{server, client} {
		wg.Go(func() {
			for range frames {
				if err := WriteFrameTo(end, frame, 1<<10); err != nil {
					t.Error(err)
					return
				}
			}
		})
		wg.Go(func() {
			for range frames {
				if _, err := ReadFrameFrom(end, 1<<10); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}
