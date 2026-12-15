package listen

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	identity "github.com/openabstractions/abstraction-identity"
)

// The configured-only vector expires after eight seconds. Leave four more
// seconds for the test guard and receiver so neither decides its result.
const callerBudgetFixtureLimit = 12 * time.Second

type callerBudgetProbe struct {
	TimeoutMS *int64 `json:"timeout_ms,omitempty"`
	Hold      bool   `json:"hold,omitempty"`
}

func TestFrameClientCallerBudgetVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/caller_budget.json") // the published copy
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = os.ReadFile(privateInput(t, "..", "..", "abstraction-ipc", "testdata", "caller_budget.json"))
	}
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name         string `json:"name"`
		ContextMS    *int64 `json:"context_ms"`
		ConfiguredMS int64  `json:"configured_ms"`
		MinMS        *int64 `json:"min_remaining_exclusive_ms"`
		MaxMS        *int64 `json:"max_remaining_inclusive_ms"`
		TimeoutAtMS  *int64 `json:"timeout_at_ms"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatalf("no caller budget vectors: %v", err)
	}
	s := serveSessionsWithBudget(t, SessionOptions{Capabilities: CapabilityTimeout}, func(int32) identity.Need {
		return framingNeed
	}, func(call *FramedCall) error {
		var probe callerBudgetProbe
		if err := json.Unmarshal(call.Frame, &probe); err != nil {
			return err
		}
		if !probe.Hold {
			return call.Reply(call.Frame)
		}
		<-call.WaitContext().Done()
		return nil
	}, callerBudgetFixtureLimit)
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			client := FrameClient{Endpoint: s.endpoint, Sessions: true, noChannel: true, Timeout: time.Duration(vector.ConfiguredMS) * time.Millisecond}
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			guard := time.AfterFunc(callerBudgetFixtureLimit, stop)
			defer guard.Stop()
			if vector.ContextMS != nil {
				var end context.CancelFunc
				ctx, end = context.WithTimeout(ctx, time.Duration(*vector.ContextMS)*time.Millisecond)
				defer end()
			}
			hold := vector.TimeoutAtMS != nil
			plain, err := json.Marshal(callerBudgetProbe{Hold: hold})
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			reply, err := client.ExchangeFrameTimedContext(ctx, plain, func(ms int64) ([]byte, error) {
				return json.Marshal(callerBudgetProbe{TimeoutMS: &ms, Hold: hold})
			})
			if hold {
				due := time.Duration(*vector.TimeoutAtMS) * time.Millisecond
				if elapsed := time.Since(started); !errors.Is(err, context.DeadlineExceeded) || elapsed < due || elapsed >= callerBudgetFixtureLimit {
					t.Fatalf("configured timeout after %v: %v, want deadline at %v", elapsed, err, due)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			var received []byte
			select {
			case received = <-s.frames:
			default:
				t.Fatal("the capable listener read no frame")
			}
			if !hold && string(received) != string(reply) {
				t.Fatalf("echo %s, frame %s", reply, received)
			}
			var probe callerBudgetProbe
			if err := json.Unmarshal(received, &probe); err != nil {
				t.Fatal(err)
			}
			switch {
			case vector.MinMS == nil && vector.MaxMS == nil:
				if probe.TimeoutMS != nil {
					t.Fatalf("unbudgeted frame supplied timeout_ms: %s", received)
				}
			case vector.MinMS == nil || vector.MaxMS == nil:
				t.Fatal("incomplete wire bounds in vector")
			case probe.TimeoutMS == nil || *probe.TimeoutMS <= *vector.MinMS || *probe.TimeoutMS > *vector.MaxMS:
				t.Fatalf("received %s, want timeout_ms in (%d, %d]", received, *vector.MinMS, *vector.MaxMS)
			}
		})
	}
}

func privateInput(t *testing.T, parts ...string) string {
	t.Helper()
	path := filepath.Join(parts...)
	if _, err := os.Stat(path); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		dir, _ := filepath.Abs(".")
		for {
			if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
				if _, err := os.Stat(filepath.Join(dir, "scripts", "split.manifest")); err == nil {
					t.Fatalf("%s is missing from the private workspace; fix the path this test names", filepath.ToSlash(path))
				}
				break
			}
			if filepath.Dir(dir) == dir {
				break
			}
			dir = filepath.Dir(dir)
		}
		t.Skipf("%s is private-workspace input this repository does not publish; the private gate runs this check", filepath.ToSlash(path))
	}
	return path
}

func TestFrameContextKeepsCancellationAndExpiredConfigurationDistinct(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	unbudgeted, stop := frameContext(parent, 0)
	defer stop()
	if deadline, ok := unbudgeted.Deadline(); ok {
		t.Fatalf("unbudgeted call acquired deadline %v", deadline)
	}

	expired, stopExpired := frameContext(parent, -time.Nanosecond)
	defer stopExpired()
	if err := expired.Err(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("negative timeout: %v", err)
	}

	caller, stopCaller := context.WithTimeout(parent, callerBudgetFixtureLimit)
	defer stopCaller()
	budgeted, stopBudgeted := frameContext(caller, -time.Nanosecond)
	defer stopBudgeted()
	deadline, _ := caller.Deadline()
	if got, ok := budgeted.Deadline(); !ok || !got.Equal(deadline) || budgeted.Err() != nil {
		t.Fatalf("caller deadline %v, child %v (present %t): %v", deadline, got, ok, budgeted.Err())
	}

	cancel()
	if err := unbudgeted.Err(); !errors.Is(err, context.Canceled) {
		t.Fatalf("caller cancellation: %v", err)
	}
}

// Models a timer whose deadline elapsed before its cancellation callback ran.
type pendingDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c pendingDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestFrameErrorDeadlineCallbackOrdering(t *testing.T) {
	ctx := pendingDeadlineContext{context.Background(), time.Now().Add(-time.Second)}
	if e := frameError(ctx, os.ErrDeadlineExceeded); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	// A server that read timeout_ms closes the call at its deadline, which
	// is never before the caller's: that close is the caller's deadline.
	if e := frameError(ctx, io.EOF); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal("expired peer close", e)
	}
	if e := frameError(ctx, ErrServerUntrusted); !errors.Is(e, ErrServerUntrusted) {
		t.Fatal("non-timeout replaced", e)
	}
	ctx.deadline = time.Now().Add(time.Hour)
	if e := frameError(ctx, os.ErrDeadlineExceeded); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("unexpired context replaced timeout", e)
	}
	if e := frameError(ctx, io.EOF); !errors.Is(e, io.EOF) {
		t.Fatal("unexpired context replaced peer close", e)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if e := frameError(canceled, os.ErrDeadlineExceeded); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
