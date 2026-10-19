package listen

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// maxAdmitted bounds the AppContainers one endpoint admits: each is one
// entry in the pipe's access list, which Windows caps at 64 KiB.
const maxAdmitted = 1024

// readmitter is a live listener whose door can be rewritten to admit a new
// set of AppContainers.
type readmitter interface {
	readmit(containers []string) error
}

type admissionEntry struct {
	owner      *Admission
	containers []string
	listeners  map[readmitter]struct{}
}

var endpointAdmission = struct {
	sync.Mutex
	entries map[string]*admissionEntry
}{entries: make(map[string]*admissionEntry)}

// Admission is the Windows AppContainer admission of a fixed set of
// endpoints this native server opens (ID-K1). The server opens it before any
// listener of those endpoints, widens it with Admit while they run, and
// closes it after closing them. Only the server names a container; no
// connection or request can change admission or gain OA operation authority
// from it. Unconfigured endpoints keep their ordinary account-only door.
type Admission struct {
	endpoints []string
}

// validContainerSID refuses anything but one AppContainer's SID in canonical
// text: S-1-15-2 and seven decimal sub-authorities. The
// all-application-packages groups have fewer and never pass.
func validContainerSID(sid string) error {
	parts := strings.Split(sid, "-")
	if len(parts) != 11 || strings.Join(parts[:4], "-") != "S-1-15-2" {
		return fmt.Errorf("listen: invalid AppContainer SID %q", sid)
	}
	for _, part := range parts[4:] {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return fmt.Errorf("listen: invalid AppContainer SID %q", sid)
		}
	}
	return nil
}

// OpenAdmission installs admission for endpoints, admitting containers from
// the start; containers may be empty. An endpoint another admission holds is
// refused.
func OpenAdmission(endpoints, containers []string) (*Admission, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("listen: admission requires endpoints")
	}
	seen := make(map[string]bool)
	for _, sid := range containers {
		if err := validContainerSID(sid); err != nil || seen[sid] {
			return nil, fmt.Errorf("listen: invalid or repeated AppContainer SID %q", sid)
		}
		seen[sid] = true
	}
	if len(containers) > maxAdmitted {
		return nil, fmt.Errorf("listen: more than %d AppContainers for one endpoint", maxAdmitted)
	}
	seen = make(map[string]bool)
	for _, endpoint := range endpoints {
		if endpoint == "" || strings.ContainsAny(endpoint, "\x00\r\n") || seen[endpoint] {
			return nil, errors.New("listen: invalid or repeated admission endpoint")
		}
		seen[endpoint] = true
	}
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	for _, endpoint := range endpoints {
		if _, exists := endpointAdmission.entries[endpoint]; exists {
			return nil, fmt.Errorf("listen: admission already configured for %s", endpoint)
		}
	}
	a := &Admission{endpoints: slices.Clone(endpoints)}
	for _, endpoint := range endpoints {
		endpointAdmission.entries[endpoint] = &admissionEntry{owner: a, containers: slices.Clone(containers), listeners: make(map[readmitter]struct{})}
	}
	return a, nil
}

// ConfigureAdmission installs fixed admission of containers for endpoints:
// OpenAdmission with at least one container, released by the returned
// function.
func ConfigureAdmission(endpoints, containers []string) (func(), error) {
	if len(containers) == 0 {
		return nil, errors.New("listen: admission requires endpoints and containers")
	}
	a, err := OpenAdmission(endpoints, containers)
	if err != nil {
		return nil, err
	}
	return a.Close, nil
}

// Admit adds containers to every endpoint of the admission. A listener
// already running rewrites its pipe's door at once, so a process of a new
// container connects without the listener restarting. A container already
// admitted is no error. A listener whose door could not be rewritten keeps
// its old door, and Admit reports it; the container stays recorded, and the
// next listener of that endpoint admits it.
func (a *Admission) Admit(containers ...string) error {
	for _, sid := range containers {
		if err := validContainerSID(sid); err != nil {
			return err
		}
	}
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	var problems []error
	for _, endpoint := range a.endpoints {
		entry := endpointAdmission.entries[endpoint]
		if entry == nil || entry.owner != a {
			return errors.New("listen: the admission is closed")
		}
		added := false
		for _, sid := range containers {
			if !slices.Contains(entry.containers, sid) {
				if len(entry.containers) >= maxAdmitted {
					return fmt.Errorf("%w: %s", ErrAdmissionFull, endpoint)
				}
				entry.containers = append(entry.containers, sid)
				added = true
			}
		}
		if !added {
			continue
		}
		for l := range entry.listeners {
			if err := l.readmit(slices.Clone(entry.containers)); err != nil {
				problems = append(problems, fmt.Errorf("listen: %s: %w", endpoint, err))
			}
		}
	}
	return errors.Join(problems...)
}

// ErrAdmissionFull refuses a container past the bound of one endpoint's
// admission (maxAdmitted).
var ErrAdmissionFull = fmt.Errorf("listen: an endpoint admits at most %d AppContainers", maxAdmitted)

// Revoke removes containers from every endpoint of the admission. A
// listener already running rewrites its pipe's door at once: a process of a
// revoked container opens no new connection, and one it holds stays until it
// closes. A container not admitted is no error.
func (a *Admission) Revoke(containers ...string) error {
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	var problems []error
	for _, endpoint := range a.endpoints {
		entry := endpointAdmission.entries[endpoint]
		if entry == nil || entry.owner != a {
			return errors.New("listen: the admission is closed")
		}
		kept := slices.DeleteFunc(slices.Clone(entry.containers), func(sid string) bool { return slices.Contains(containers, sid) })
		if len(kept) == len(entry.containers) {
			continue
		}
		entry.containers = kept
		for l := range entry.listeners {
			if err := l.readmit(slices.Clone(kept)); err != nil {
				problems = append(problems, fmt.Errorf("listen: %s: %w", endpoint, err))
			}
		}
	}
	return errors.Join(problems...)
}

// Containers is every container the admission admits, in the order admitted.
func (a *Admission) Containers() []string {
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	if len(a.endpoints) == 0 {
		return nil
	}
	if entry := endpointAdmission.entries[a.endpoints[0]]; entry != nil && entry.owner == a {
		return slices.Clone(entry.containers)
	}
	return nil
}

// Close releases the endpoints. Listeners still open keep their doors.
func (a *Admission) Close() {
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	for _, endpoint := range a.endpoints {
		if entry := endpointAdmission.entries[endpoint]; entry != nil && entry.owner == a {
			delete(endpointAdmission.entries, endpoint)
		}
	}
}

func admittedContainers(endpoint string) []string {
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	if entry := endpointAdmission.entries[endpoint]; entry != nil {
		return slices.Clone(entry.containers)
	}
	return nil
}

// attachAdmission joins l to endpoint's admission, if one is configured, and
// brings its door up to date with what was admitted while it was created.
// It holds the admission lock across the rewrite, so a concurrent Admit
// never sees its newer door replaced by an older one.
func attachAdmission(endpoint string, l readmitter, used []string) error {
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	entry := endpointAdmission.entries[endpoint]
	if entry == nil {
		return nil
	}
	entry.listeners[l] = struct{}{}
	if slices.Equal(entry.containers, used) {
		return nil
	}
	return l.readmit(slices.Clone(entry.containers))
}

// detachAdmission removes l from every admission entry.
func detachAdmission(l readmitter) {
	endpointAdmission.Lock()
	defer endpointAdmission.Unlock()
	for _, entry := range endpointAdmission.entries {
		delete(entry.listeners, l)
	}
}
