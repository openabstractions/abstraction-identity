//go:build windows

package identity

import (
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

// BoxMembers reports whether process is a member of one running box's job
// object (architect ruling 40, second addendum). process is the pinned peer's
// handle, open for PROCESS_QUERY_LIMITED_INFORMATION; the check answers with
// IsProcessInJob against the job the box's launch created, and an answer it
// cannot reach is false.
type BoxMembers func(process windows.Handle) bool

// boxJobs holds, per box AppContainer SID, the membership checks this
// process admitted (AdmitBoxMembers).
var boxJobs = struct {
	sync.Mutex
	checks map[string]map[*BoxMembers]bool
}{checks: map[string]map[*BoxMembers]bool{}}

// AdmitBoxMembers records members as a way this process proves that a peer
// carrying the AppContainer SID container is a process of that box, until
// release (ruling 40's second addendum). The launch that creates a box's job
// admits its own check, and the runtime admits one for every box it records,
// beside its server query admission (AdmitServerQueries). A peer in a box's
// container that no admitted check names a member gets user-level proof only:
// its container is reported with no Box (BoxSubjectOf is false), and its
// path, package and code are withdrawn as for a low-integrity caller.
// release is idempotent.
func AdmitBoxMembers(container string, members BoxMembers) (release func()) {
	if members == nil || !strings.HasPrefix(container, "S-1-15-2-") {
		return func() {}
	}
	key := &members
	boxJobs.Lock()
	if boxJobs.checks[container] == nil {
		boxJobs.checks[container] = map[*BoxMembers]bool{}
	}
	boxJobs.checks[container][key] = true
	boxJobs.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			boxJobs.Lock()
			defer boxJobs.Unlock()
			delete(boxJobs.checks[container], key)
			if len(boxJobs.checks[container]) == 0 {
				delete(boxJobs.checks, container)
			}
		})
	}
}

// boxJobMember reports whether an admitted check names process a member of
// the box whose container is container. The checks run outside the lock: one
// may open the box's launcher.
func boxJobMember(container string, process windows.Handle) bool {
	if container == "" || process == 0 {
		return false
	}
	boxJobs.Lock()
	checks := make([]BoxMembers, 0, len(boxJobs.checks[container]))
	for c := range boxJobs.checks[container] {
		checks = append(checks, *c)
	}
	boxJobs.Unlock()
	for _, check := range checks {
		if check(process) {
			return true
		}
	}
	return false
}

// bindBoxJob records whether the pinned process proc is a member of its
// box's job (boxJob), and reports a container that names a box with no Box
// when it is not: the box's AppContainer SID is a name any process of the
// account can start a program under, and the job binds the box to the
// runtime's own launch. Every Windows peer constructor calls it before
// capLowIntegrity, and once more on its way out (unbindOutsideBox), so a
// constructor that returns before it pins the process reports no box.
func (p *Peer) bindBoxJob(proc windows.Handle) {
	u, proof := p.User.Get()
	if proof == ProofNone || u.Container.Box == "" {
		return
	}
	p.boxJob = boxJobMember(u.Container.ID, proc)
	p.unbindOutsideBox()
}

// whyOutsideBox is the reason a peer in a box's container that is no member
// of the box's job carries.
const whyOutsideBox = "outside_box: the process carries an OA box's AppContainer SID and is no member of the job object the box's launch created, so its container is no box and it is proven to its user only"

// unbindOutsideBox reports a peer's container with no Box unless its pinned
// process was proven a member of the box's job (bindBoxJob; architect ruling
// 40, second addendum). Any process of the account can start a program with a
// box's AppContainer SID, since the SID derives from the box's name; the
// runtime's own launch puts the box's processes in a job that forbids
// breakaway, so membership binds a peer to that launch and covers every child
// of the boxed app. The peer keeps its container, the AppContainer it runs
// in, and is then any other AppContainer caller: lowIntegrity reads it, and it
// is proven to its user only.
func (p *Peer) unbindOutsideBox() {
	if p == nil || p.boxJob {
		return
	}
	u, proof := p.User.Get()
	if proof == ProofNone || u.Container.Box == "" {
		return
	}
	u.Container.Box = ""
	p.User = attr("user", u, proof, joinWhy(p.User.Why(), whyOutsideBox))
	p.note("%s", whyOutsideBox)
}
