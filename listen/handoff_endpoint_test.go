package listen

import (
	"reflect"
	"strings"
	"testing"

	identity "github.com/openabstractions/abstraction-identity"
)

// A handoff endpoint carries the XPC ceiling (ID-M7): CanEver and Ceiling
// answer for it exactly as CeilingFor(TransportXPC) does on this platform,
// and a malformed id is refused before any transport is chosen.
func TestXPCHandoffEndpointUsesTheXPCCeiling(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 2)
	endpoint, err := HandoffEndpoint("xpc:com.openabstractions.isolated.proof.runtime-v1", id)
	if err != nil || endpoint != "xpc-handoff:com.openabstractions.isolated.proof.runtime-v1:"+id {
		t.Fatalf("HandoffEndpoint = %q, %v", endpoint, err)
	}
	want, wantErr := identity.CeilingFor(identity.TransportXPC)
	got, gotErr := Ceiling(endpoint)
	if (wantErr == nil) != (gotErr == nil) || !reflect.DeepEqual(got, want) {
		t.Fatalf("Ceiling(handoff) = %+v, %v; CeilingFor(XPC) = %+v, %v", got, gotErr, want, wantErr)
	}
	wantCan := wantErr
	if wantErr == nil {
		wantCan = want.CanEver(Program)
	}
	if gotCan := CanEver(endpoint, Program); (gotCan == nil) != (wantCan == nil) {
		t.Fatalf("CanEver(handoff, Program) = %v; XPC ceiling says %v", gotCan, wantCan)
	}
	if !MessageEndpoint(endpoint) || MessageEndpoint("/tmp/provider.sock") {
		t.Fatal("MessageEndpoint misreads the handoff form or a socket path")
	}
	for _, bad := range []string{"xpc-handoff:svc:" + strings.ToUpper(id), "xpc-handoff:svc:local-stores", "xpc-handoff:" + id, "xpc-handoff:a/b:" + id} {
		if _, err := Ceiling(bad); err == nil {
			t.Fatalf("Ceiling(%q) accepted a malformed handoff endpoint", bad)
		}
	}
	if _, err := HandoffEndpoint("/tmp/runtime.sock", id); err == nil {
		t.Fatal("HandoffEndpoint accepted a socket runtime endpoint")
	}
}
