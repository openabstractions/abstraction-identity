package listen

import (
	"context"
	"time"
)

// SessionsWithParkedWait is for a native local endpoint whose complete
// dispatcher validates parked Observe before promoting any call. Only local
// listener implementations in this package qualify for the hello bit.
func SessionsWithParkedWait(l Listener, opts SessionOptions) Listener {
	_, opts.localParkedWait = l.(interface{ localParkedListener() })
	return Sessions(l, opts)
}

// AdmitParkedWait permits the validated method to park on a kept local hello
// that carried the capability. timeoutMs is the wire budget only. The caller
// may stop waiting at a separate local deadline.
func (k *FramedCall) AdmitParkedWait(lifetime context.Context, timeoutMs *int64, configuredLimit time.Duration) (time.Time, error) {
	return k.admitParkedWait(lifetime, timeoutMs, configuredLimit, time.Time{})
}

// AdmitParkedObservation uses the same native admission and reply fence as
// AdmitParkedWait, with the caller's recorded evidence expiry as another bound.
func (k *FramedCall) AdmitParkedObservation(lifetime context.Context, timeoutMs *int64, configuredLimit time.Duration) (time.Time, error) {
	k.mu.Lock()
	var evidenceUntil time.Time
	if k.binding != nil {
		evidenceUntil = k.binding.EvidenceValidUntil()
	}
	k.mu.Unlock()
	return k.admitParkedWait(lifetime, timeoutMs, configuredLimit, evidenceUntil)
}

func (k *FramedCall) admitParkedWait(lifetime context.Context, timeoutMs *int64, configuredLimit time.Duration, end time.Time) (time.Time, error) {
	call, kept := k.conn.(*sessionCall)
	if !kept || call.s.capabilities&capabilityParkedWait == 0 {
		return time.Time{}, ErrSessionProtocol
	}
	// An implausibly large wire timeout reads absent, as in IPC-A1.
	const maxTimeoutMs = 100 * 365 * 24 * 3600 * 1000
	if timeoutMs != nil && *timeoutMs <= maxTimeoutMs {
		budget := time.Duration(max(0, *timeoutMs)) * time.Millisecond
		if configuredLimit > 0 {
			budget = min(budget, configuredLimit)
		}
		if budgetEnd := k.receivedAt.Add(budget); end.IsZero() || budgetEnd.Before(end) {
			end = budgetEnd
		}
	}
	if err := k.promoteParked(lifetime, end); err != nil {
		return time.Time{}, err
	}
	return end, nil
}
