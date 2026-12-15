package listen

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

const dripHelperEndpoint = "OA_TEST_DRIP_ENDPOINT"

// dripCallers is more connections than the host has places.
const dripCallers = 40

// dripPlaces is the host's places, as most OA hosts have.
const dripPlaces = 32

func TestDripHelper(t *testing.T) {
	endpoint := os.Getenv(dripHelperEndpoint)
	if endpoint == "" {
		t.Skip("run by TestDripIsBoundedByCores")
	}
	reply, err := (FrameClient{Endpoint: endpoint, noChannel: true}).ExchangeFrameContext(t.Context(), []byte("other"))
	if err != nil || string(reply) != "ok" {
		t.Fatalf("reply %q %v", reply, err)
	}
}

// One program drips 40 requests a byte at a time, each just inside the idle
// limit, at a host of 32 places. A second program's call is still served
// while every drip goes on: a request still arriving holds no place, and the
// drips read at most CallerShare at once.
func TestDripIsBoundedByCores(t *testing.T) {
	endpoint := framedEndpoint(t)
	l, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(context.Background(), testEnd(t))
	defer cancel()
	slots := NewCallAdmission(dripPlaces)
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
				//unchecked: a reply the caller does not read changes nothing here
				k.Reply([]byte("ok"))
			}()
		}
	}()
	defer l.Close()
	drip := IOIdle() / 2
	for range dripCallers {
		conn, err := dialFramed(ctx, endpoint)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go func(w io.Writer) {
			var h [4]byte
			binary.BigEndian.PutUint32(h[:], 1000)
			if _, err := w.Write(h[:]); err != nil {
				return
			}
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(drip):
				}
				if _, err := w.Write([]byte{1}); err != nil {
					return
				}
			}
		}(conn)
	}
	// Let every drip reach its read, past the first drip byte.
	time.Sleep(drip + drip/2)
	other := filepath.Join(t.TempDir(), "other-program.exe")
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, self, 0o700); err != nil {
		t.Fatal(err)
	}
	helper := exec.CommandContext(ctx, other, "-test.run=^TestDripHelper$")
	helper.Env = append(os.Environ(), dripHelperEndpoint+"="+endpoint)
	var out bytes.Buffer
	helper.Stdout, helper.Stderr = &out, &out
	if err := helper.Run(); err != nil {
		t.Fatalf("the second program's call was not served while the drips went on: %v\n%s", err, out.String())
	}
}
