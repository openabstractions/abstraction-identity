package identity

import (
	"os"
	"strconv"
	"sync"
)

// heldVerification is one signature verification of one content of a file
// under one policy, running now. done closes when it ends; still is whether
// the content's stamp held through it.
type heldVerification struct {
	done  chan struct{}
	code  Code
	proof Proof
	keys  SignerKeys
	err   error
	still bool
}

// heldVerifications are the verifications running now, by content stamp and
// policy. Nothing is kept after a verification ends: a later call verifies
// again.
var heldVerifications struct {
	sync.Mutex
	running map[string]*heldVerification
}

// joinHeldVerification answers verify for the file f holds. When a
// verification of the same content (heldStamp: on Windows the file ID and a
// closed journal record's change number) under the same policy runs now, it
// waits for that one and answers its result, provided the content's stamp
// held through it; otherwise it verifies itself. policy names everything
// besides the bytes the verdict depends on: the path hint, the revocation
// mode and the trust lists' generations. A file without a content stamp is
// verified on its own.
func joinHeldVerification(f *os.File, policy string, verify func(*SignerKeys) (Code, Proof, error), keys *SignerKeys) (Code, Proof, error) {
	stamp, still := heldStamp(f)
	if stamp == "" {
		return verify(keys)
	}
	_, devTrust := DevTrustKeys()
	key := stamp + "\x00" + policy + "\x00" + strconv.FormatUint(devTrust, 10) + "\x00" + strconv.FormatUint(revokedGeneration(), 10)
	heldVerifications.Lock()
	if running, ok := heldVerifications.running[key]; ok {
		heldVerifications.Unlock()
		<-running.done
		if running.still && still() {
			if keys != nil {
				*keys = running.keys
			}
			return running.code, running.proof, running.err
		}
		return verify(keys)
	}
	if heldVerifications.running == nil {
		heldVerifications.running = map[string]*heldVerification{}
	}
	v := &heldVerification{done: make(chan struct{})}
	heldVerifications.running[key] = v
	heldVerifications.Unlock()
	defer func() {
		heldVerifications.Lock()
		delete(heldVerifications.running, key)
		heldVerifications.Unlock()
		close(v.done)
	}()
	v.code, v.proof, v.err = verify(&v.keys)
	v.still = still()
	if keys != nil {
		*keys = v.keys
	}
	return v.code, v.proof, v.err
}
