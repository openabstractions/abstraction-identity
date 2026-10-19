//go:build windows || linux

package identity

import "time"

// inheritedServerBinding is ID-T8's server binding of a dialed socket with
// the inherited-endpoint rule on top: the pinned process the kernel names
// must be this process or a member of the engine's job, at bind and at each
// recheck.
type inheritedServerBinding struct {
	inner   binder
	process Process
	job     TreeContains
}

func bindInheritedServer(h Handle, job TreeContains) (binder, *Peer, error) {
	// The connection exists already; a server created after this moment is
	// not the one that accepted it.
	inner, peer, err := bindUnixServer(h, &Options{ConnectedAt: time.Now(), SkipCodeSignature: true})
	if err != nil {
		return nil, nil, err
	}
	process, _ := peer.Process.Get()
	if err := inheritedServerAdmits(process, job); err != nil {
		//unchecked: best-effort handle release on an error path that already returns the admission refusal
		inner.release()
		return nil, nil, err
	}
	peer.note("inherited endpoint: the server end is the engine's job; pid %d is this launcher or a member of that job", process.PID)
	return &inheritedServerBinding{inner: inner, process: process, job: job}, peer, nil
}

// recheck asks the kernel again through the pinned binding, which refuses a
// different process, and asks the job again while the process runs: a
// process that has exited contradicts nothing.
func (b *inheritedServerBinding) recheck() error {
	if err := b.inner.recheck(); err != nil {
		return err
	}
	if live, err := b.inner.alive(); err != nil || !live {
		return nil
	}
	return inheritedServerAdmits(b.process, b.job)
}

func (b *inheritedServerBinding) alive() (bool, error) { return b.inner.alive() }

func (b *inheritedServerBinding) release() error { return b.inner.release() }
