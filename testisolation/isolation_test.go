package testisolation

import (
	"os"
	"strings"
	"testing"
)

func TestTheTestProcessHasAnUnservedEndpoint(t *testing.T) {
	endpoint := os.Getenv(Endpoint)
	if os.Getenv(Allow) != "1" && (endpoint == "" || Installed(endpoint)) {
		t.Fatalf("endpoint %q", endpoint)
	}
	if !Installed(`\\.\pipe\openabstractions-user-S-1-5-21-1-2-3-1001-runtime-v1`) || Installed(Unserved(true, 7)) {
		t.Fatal("installed endpoint names")
	}
	if !strings.Contains(Unserved(true, 7), `oa-test-unserved-7-`) {
		t.Fatal(Unserved(true, 7))
	}
}

func TestOnlyTheInstalledRuntimeNameIsTheInstalledOne(t *testing.T) {
	const sid = `S-1-5-21-3833002460-2194338898-3510754826-1001`
	for _, name := range []string{
		`\\.\pipe\openabstractions-user-` + sid + `-runtime`,
		`\\.\pipe\openabstractions-user-` + sid + `-runtime-v1`,
		`\\.\pipe\openabstractions-user-` + sid + `-runtime-v2`,
		`\\.\pipe\openabstractions-machine-runtime`,
		`\\.\pipe\openabstractions-machine-runtime-v1`,
		`\\.\pipe\OpenAbstractions-User-` + sid + `-Runtime-V1`,
		`\\.\pipe\openabstractions-user-` + sid + `-runtime-v1. `,
	} {
		if !Installed(name) {
			t.Errorf("%s is the installed runtime", name)
		}
	}
	for _, name := range []string{
		`\\.\pipe\openabstractions-user-` + sid + `-plug-1567199300-runtime`,
		`\\.\pipe\openabstractions-user-` + sid + `-runtime-v1-test`,
		`\\.\pipe\x-openabstractions-user-` + sid + `-runtime-v1`,
		`\\.\pipe\openabstractions-user-not-a-sid-runtime-v1`,
		`\\.\pipe\openabstractions-machine-plug-1-runtime`,
	} {
		if Installed(name) {
			t.Errorf("%s is not the installed runtime", name)
		}
	}
}
