//go:build !windows

package identity

// packageContainer is false: no other platform has AppContainers.
func packageContainer(string, string) bool { return false }

// TODO(ruling 40, second addendum): Windows reports a box's container as the
// box only for a member of the job object the box's launch created
// (bindBoxJob, AdmitBoxMembers). When boxes ship here, a Linux peer is the box
// only inside the box's cgroup, and a macOS peer only in the lineage of the
// audit token of the process the launch spawned. No peer here reports a box
// until then.
