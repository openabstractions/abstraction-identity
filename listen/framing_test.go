package listen

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	framing "github.com/openabstractions/abstraction-identity/go/abstraction/ipc/framing"
)

// The framing words exist once, in abstraction-ipc/framing.thrift. This reads
// the contract's table and both generated outputs, Go and the native library's
// C++, and requires one set of values.
func TestFramingWordsMatchTheirDefinition(t *testing.T) {
	goWords := map[string]int64{
		"session_flag": framing.SessionFlag, "one_way_flag": framing.OneWayFlag, "length_mask": framing.LengthMask,
		"session_accept": framing.SessionAccept, "session_decline": framing.SessionDecline,
		"session_unsupported": framing.SessionUnsupported, "session_hello": framing.SessionHello,
		"hello_tags": framing.HelloTags, "hello_answered": framing.HelloAnswered, "hello_accept": framing.HelloAccept,
		"hello_decline": framing.HelloDecline, "hello_single": framing.HelloSingle,
		"hello_capabilities": framing.HelloCapabilities, "capability_timeout": framing.CapabilityTimeout, "capability_parked_wait": framing.CapabilityParkedWait,
		"capability_request_shift": framing.CapabilityRequestShift, "capability_request_mask": framing.CapabilityRequestMask,
		"channel_open": framing.ChannelOpen, "control_floor": framing.ControlFloor,
		"control_closing": framing.ControlClosing, "control_proof_refusal": framing.ControlProofRefusal,
		"control_call_cancel": framing.ControlCallCancel, "control_call_ended": framing.ControlCallEnded,
		"control_call_refused":    framing.ControlCallRefused,
		"channel_calls_in_flight": framing.ChannelCallsInFlight,
	}
	contract := words(t, privateInput(t, "..", "..", "abstraction-ipc", "CONTRACT.md"), `(?m)^\| `+"`"+`([a-z_]+)`+"`"+` \| `+"`"+`(0x[0-9A-F]{8}|\d+)`+"`"+` \|$`, nil)
	cpp := words(t, "../cpp/abstraction/ipc/framing/rec.h", `inline constexpr std::int64_t k([A-Za-z]+) = (\d+)LL;`, snake)
	for name, want := range goWords {
		if contract[name] != want {
			t.Errorf("CONTRACT.md IPC-S12 %s = %#x, generated Go %#x", name, contract[name], want)
		}
		if cpp[name] != want {
			t.Errorf("generated C++ %s = %#x, generated Go %#x", name, cpp[name], want)
		}
	}
	if len(contract) != len(goWords) || len(cpp) != len(goWords) {
		t.Errorf("words: contract %d, C++ %d, Go %d; each lists every word once", len(contract), len(cpp), len(goWords))
	}
}

func words(t *testing.T, path, pattern string, name func(string) string) map[string]int64 {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(string(text), -1) {
		v, err := strconv.ParseInt(m[2], 0, 64)
		if err != nil {
			t.Fatal(err)
		}
		key := m[1]
		if name != nil {
			key = name(key)
		}
		out[key] = v
	}
	return out
}

// snake turns the C++ spelling SessionFlag into the definition's session_flag.
func snake(camel string) string {
	var b strings.Builder
	for i, r := range camel {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}
