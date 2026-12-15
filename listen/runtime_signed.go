package listen

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	identity "github.com/openabstractions/abstraction-identity"
)

var runtimePublisher atomic.Pointer[func(identity.ImageEvidence) bool]

// SetRuntimePublisher names the test of a verified signature that
// ServerExpectation.RuntimeSigned applies: whether it is the runtime
// publisher's. Until it is set, a RuntimeSigned expectation admits no
// signed image.
func SetRuntimePublisher(own func(identity.ImageEvidence) bool) {
	if own == nil {
		runtimePublisher.Store(nil)
		return
	}
	runtimePublisher.Store(&own)
}

func ownRuntimeImage(ev identity.ImageEvidence) bool {
	own := runtimePublisher.Load()
	return own != nil && (*own)(ev)
}

// runtimeInstance names one server process instance.
type runtimeInstance struct {
	pid        int
	start      int64
	generation uint32
	program    string
}

// runtimePeer is what the binding proved about the server beside its
// program path: its process, its verified code where the binding checks
// code, and the file identity of the image its process was captured
// running.
type runtimePeer struct {
	pid      int
	code     identity.Attr[identity.Code]
	imageKey string
	keyKnown bool
}

func runtimePeerOf(p *identity.Peer, process identity.Process) runtimePeer {
	key, known := p.ImageFileKey()
	return runtimePeer{pid: process.PID, code: p.Code, imageKey: key, keyKnown: known}
}

// runtimeVerdicts holds the image verdict of each server process instance,
// so a call never waits on a second check of the same process. A check that
// could not read the image holds no verdict, and the next connection asks
// again.
var runtimeVerdicts sync.Map // runtimeInstance -> *runtimeVerdict

type runtimeVerdict struct {
	once sync.Once
	err  error
	read bool
}

// readRuntimeImage is the system's runtime image check.
var readRuntimeImage = verifyRuntimeImage

// checkRuntimeImage applies identity.RuntimeImageAdmits to the image the
// proven server process runs, once per process instance. An image with no
// signature connects where unsignedRuntimeConnects holds, with one log line
// naming the program and the reason.
func checkRuntimeImage(process identity.Process, program string, peer runtimePeer) error {
	key := runtimeInstance{pid: process.PID, start: process.StartTime.UnixNano(), generation: process.Generation, program: program}
	v, _ := runtimeVerdicts.LoadOrStore(key, &runtimeVerdict{})
	verdict := v.(*runtimeVerdict)
	verdict.once.Do(func() {
		verdict.read, verdict.err = runtimeImageVerdictRead(program, peer)
		if verdict.err != nil {
			slog.Warn("listen: the runtime was refused", "program", program, "pid", process.PID, "reason", verdict.err)
		}
	})
	if !verdict.read {
		runtimeVerdicts.CompareAndDelete(key, verdict)
	}
	return verdict.err
}

func runtimeImageVerdict(program string, peer runtimePeer) error {
	_, err := runtimeImageVerdictRead(program, peer)
	return err
}

// runtimeImageVerdictRead is runtimeImageVerdict with whether the image was
// read, which makes its answer a verdict on the image.
func runtimeImageVerdictRead(program string, peer runtimePeer) (bool, error) {
	code, proof, rule, err := readRuntimeImage(program, peer)
	read := err == nil
	rule.Own = ownRuntimeImage
	err = identity.RuntimeImageAdmits(code, proof, err, rule)
	if err != nil && unsignedRuntimeConnects && errors.Is(err, identity.ErrRuntimeUnsigned) {
		slog.Info("listen: the runtime carries no signature and connects", "program", program, "reason", err)
		return read, nil
	}
	if err != nil {
		return read, fmt.Errorf("the runtime %s was refused: %w", program, err)
	}
	return read, nil
}

// appleRuntimeImage places the code signature the Security framework
// verified for a macOS server. No verdict, no signature and an ad hoc
// signature, which names no team and no certificate, read as unsigned. A
// signature with a team or a listed development key keeps its verdict.
func appleRuntimeImage(code identity.Code, proof identity.Proof) (identity.Code, identity.Proof) {
	switch {
	case proof == identity.ProofNone:
		if code.Status == "" {
			code.Status = "the code signature check could not be made"
		}
		return code, identity.ProofUnsigned
	case proof == identity.ProofBound && code.TeamID == "" && code.DevPublisher == "" && code.Subject == "":
		code.Status = "ad hoc signature"
		return code, identity.ProofUnsigned
	}
	return code, proof
}
