package listen

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	identity "github.com/openabstractions/abstraction-identity"
)

// The service and method a log line names are the envelope's exact keys,
// cut to 64 bytes of valid UTF-8 with control characters replaced.
func TestCallServiceMethodNamesAreBounded(t *testing.T) {
	read := func(frame string) (string, string) {
		return identity.CallServiceMethod(DispatchContext(context.Background(), &FramedCall{Frame: []byte(frame)}))
	}
	long := strings.Repeat("é", 40)
	service, method := read(`{"service":"` + long + `","method":"a\nb\u0007c"}`)
	if len(service) > 64 || !utf8.ValidString(service) || !strings.HasPrefix(long, service) || service == "" {
		t.Fatalf("long service read %q", service)
	}
	if method != "a?b?c" {
		t.Fatalf("method with control characters read %q", method)
	}
	if service, method := read(`{"SERVICE":"x","Method":"y"}`); service != "" || method != "" {
		t.Fatalf("keys in other letter case read %q %q", service, method)
	}
}
