package identity

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// realMaker is one program's signer and version fields, extracted read-only
// from the installed program. No program is committed.
type realMaker struct {
	Program      string `json:"program"`
	Trusted      bool   `json:"trusted"`
	Catalog      bool   `json:"catalog"`
	Organization string `json:"organization"`
	CommonName   string `json:"common_name"`
	Country      string `json:"country"`
	State        string `json:"state"`
	Locality     string `json:"locality"`
	SerialNumber string `json:"serial_number"`
	Jurisdiction string `json:"jurisdiction"`
	Product      string `json:"product"`
	OriginalName string `json:"original_name"`
	RunsScripts  bool   `json:"runs_scripts"`
	Publisher    bool   `json:"publisher"`
}

func (m realMaker) code() Code {
	return Code{Trusted: m.Trusted, Catalog: m.Catalog, Status: "valid", Organization: m.Organization, CommonName: m.CommonName, Country: m.Country, State: m.State, Locality: m.Locality,
		SerialNumber: m.SerialNumber, Jurisdiction: m.Jurisdiction, Product: m.Product, OriginalName: m.OriginalName}
}

func readRealMakers(t *testing.T) []realMaker {
	t.Helper()
	data, err := os.ReadFile("testdata/real-makers.json")
	if err != nil {
		t.Fatal(err)
	}
	var makers []realMaker
	if err := json.Unmarshal(data, &makers); err != nil || len(makers) != 4 {
		t.Fatalf("the real-makers fixture: %v %d", err, len(makers))
	}
	return makers
}

// MakerOfCode names the maker of all four real programs; PublisherOfCode
// names a publisher for Claude desktop alone, the only one with a product
// and an original file name.
func TestMakerOfRealFiles(t *testing.T) {
	for _, m := range readRealMakers(t) {
		maker, ok := MakerOfCode(m.code(), ProofBound)
		if !ok {
			t.Errorf("%s: no maker", m.Program)
			continue
		}
		spelled, ok := maker.String()
		if !ok || !strings.HasPrefix(spelled, makerPrefix) || maker.Name() != m.Organization || maker.State != m.State || maker.Locality != m.Locality {
			t.Errorf("%s: maker %q %v named %q", m.Program, spelled, ok, maker.Name())
		}
		if again, ok := ParseMaker(spelled); !ok || again != maker {
			t.Errorf("%s: %q does not read back", m.Program, spelled)
		}
		if _, ok := PublisherOfCode(m.code(), ProofBound); ok != m.Publisher {
			t.Errorf("%s: PublisherOfCode %v, want %v", m.Program, ok, m.Publisher)
		}
		if _, ok := MakerOfCode(m.code(), ProofUnsigned); ok {
			t.Errorf("%s: a maker without a bound proof", m.Program)
		}
		catalog := m.code()
		catalog.Catalog = true
		if _, ok := MakerOfCode(catalog, ProofBound); ok {
			t.Errorf("%s: a maker through a system catalog", m.Program)
		}
	}
}
