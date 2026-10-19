package identity

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

func subjectDER(t *testing.T, attributes ...pkix.AttributeTypeAndValue) []byte {
	t.Helper()
	var name pkix.RDNSequence
	for _, a := range attributes {
		name = append(name, pkix.RelativeDistinguishedNameSET{a})
	}
	der, err := asn1.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSubjectSignerReadsEachAttributeOnce(t *testing.T) {
	at := func(oid asn1.ObjectIdentifier, v string) pkix.AttributeTypeAndValue {
		return pkix.AttributeTypeAndValue{Type: oid, Value: v}
	}
	o := func(v string) pkix.AttributeTypeAndValue { return at(oidOrganization, v) }
	cn := func(v string) pkix.AttributeTypeAndValue { return at(oidCommonName, v) }
	got, ok := subjectSigner(subjectDER(t, at(oidCountry, "US"), at(oidJurisdiction, "US"), at(oidSerialNumber, "5354329"), o("Discord Inc."), cn("Discord Inc.")))
	if !ok || got != (leafSubject{organization: "Discord Inc.", commonName: "Discord Inc.", country: "US", serialNumber: "5354329", jurisdiction: "US"}) {
		t.Fatalf("got %+v %v", got, ok)
	}
	if got, ok := subjectSigner(subjectDER(t, cn("Jane Developer"))); !ok || got != (leafSubject{commonName: "Jane Developer"}) {
		t.Fatalf("an individual signer has a CN alone: %+v %v", got, ok)
	}
	// A repeated attribute is ambiguous: the subject names no signer.
	for _, der := range [][]byte{
		subjectDER(t, o("Discord Inc."), o("Evil Ltd"), cn("Discord Inc.")),
		subjectDER(t, o("Discord Inc."), cn("Discord Inc."), cn("Evil")),
		subjectDER(t, at(oidCountry, "US"), at(oidCountry, "GB"), cn("x")),
		subjectDER(t, o("Discord Inc.")),
		append(subjectDER(t, cn("x")), 0),
		{0x30, 0x80},
	} {
		if got, ok := subjectSigner(der); ok {
			t.Fatalf("ambiguous or malformed subject named %+v", got)
		}
	}
}

func TestPublisherSubjectGrammarRoundTripsAndEscapes(t *testing.T) {
	cases := []Publisher{
		{Organization: "Discord Inc.", CommonName: "Discord Inc.", Country: "US", Product: "Discord", OriginalName: "Discord.exe"},
		{CommonName: "Jane Developer", Product: "Jane's Tool", OriginalName: "tool.exe"},
		{Organization: "A/B; 100% Corp", CommonName: "A/B", SerialNumber: "HRB 1", Jurisdiction: "DE", Product: "x/y;z%", OriginalName: "a;b.exe"},
		{Team: "ABCDE12345", Product: "com.example.app"},
	}
	for _, p := range cases {
		s, ok := p.Subject()
		if !ok || !strings.HasPrefix(s, PublisherSubjectPrefix) {
			t.Fatalf("%+v: %q %v", p, s, ok)
		}
		back, ok := ParsePublisherSubject(s)
		if !ok || back != p {
			t.Fatalf("%q parsed as %+v %v", s, back, ok)
		}
		if strings.Count(strings.TrimPrefix(s, PublisherSubjectPrefix), "/") != 1 {
			t.Fatalf("%q: the product separator is not unique", s)
		}
	}
	if s, _ := (Publisher{Organization: "Discord Inc.", CommonName: "Discord Inc.", Country: "US", Product: "Discord", OriginalName: "Discord.exe"}).Subject(); s != "publisher:Discord Inc.;Discord Inc.;US;;/Discord;Discord.exe" {
		t.Fatalf("spelling %q", s)
	}
	// Two companies of one name in different countries are two publishers;
	// two programs of one product are two subjects.
	us, _ := (Publisher{Organization: "Acme", CommonName: "Acme", Country: "US", Product: "Tool", OriginalName: "tool.exe"}).Subject()
	gb, _ := (Publisher{Organization: "Acme", CommonName: "Acme", Country: "GB", Product: "Tool", OriginalName: "tool.exe"}).Subject()
	runner, _ := (Publisher{Organization: "Acme", CommonName: "Acme", Country: "US", Product: "Tool", OriginalName: "runner.exe"}).Subject()
	if us == gb || us == runner {
		t.Fatalf("%q %q %q", us, gb, runner)
	}
	if _, ok := (Publisher{Organization: "Acme", CommonName: "Acme", Product: "Tool"}).Subject(); ok {
		t.Fatal("a Windows publisher subject needs the signed OriginalFilename")
	}
	for _, s := range []string{
		"publisher:Discord Inc.;Discord Inc.;US;;/Discord;Discord.exe/x",
		"publisher:Discord Inc.;Discord Inc.;US;;/%2f;x.exe",
		"publisher:Discord Inc.;Discord Inc.;US;;",
		"publisher:Discord Inc.;Discord Inc./Discord;Discord.exe",
		"publisher:;;;;/Discord;Discord.exe",
		"publisher:abcde12345/com.example.app",
		"publisher:ABCDE12345/com.example app",
		"publisher:ABCDE12345/com.example.app;x",
		"Publisher:Discord Inc.;Discord Inc.;US;;/Discord;Discord.exe",
	} {
		if ValidPublisherSubject(s) {
			t.Fatalf("%q accepted", s)
		}
	}
}

func TestPublisherPartRefusesDisplaySpoofingCharacters(t *testing.T) {
	for _, v := range []string{"", " Discord", "Discord ", "Dis‮cord", "Dis​cord", "Dis\ncord", "Dis cord", "Dis�cord", strings.Repeat("a", MaxPublisherPart+1), "\xff"} {
		if publisherPart(v) {
			t.Fatalf("%q accepted", v)
		}
		if _, ok := (Publisher{Organization: "O", CommonName: v, Product: "P", OriginalName: "p.exe"}).Subject(); ok {
			t.Fatalf("CN %q accepted", v)
		}
	}
	// A lookalike name is accepted as its own bytes: it is another publisher.
	real, _ := (Publisher{Organization: "Microsoft Corporation", CommonName: "Microsoft Corporation", Product: "Teams", OriginalName: "ms-teams.exe"}).Subject()
	fake, ok := (Publisher{Organization: "Microsoft Corporatіon", CommonName: "Microsoft Corporation", Product: "Teams", OriginalName: "ms-teams.exe"}).Subject()
	if !ok || fake == real {
		t.Fatalf("a lookalike organisation must be a different subject: %q %q", real, fake)
	}
}

func TestPublisherOfCodeNeedsAnAcceptedNonCatalogSignatureNamingAProduct(t *testing.T) {
	signed := Code{Trusted: true, Status: "valid", Organization: "Discord Inc.", CommonName: "Discord Inc.", Product: "Discord", OriginalName: "Discord.exe"}
	if p, ok := PublisherOfCode(signed, ProofBound); !ok || p.Name() != "Discord Inc." {
		t.Fatalf("signed program: %+v %v", p, ok)
	}
	for name, c := range map[string]struct {
		code  Code
		proof Proof
	}{
		"untrusted":               {Code{Organization: "Discord Inc.", CommonName: "Discord Inc.", Product: "Discord", Status: "no signature"}, ProofUnsigned},
		"pid proof":               {signed, ProofPID},
		"catalog":                 {Code{Trusted: true, Catalog: true, Organization: "Microsoft Corporation", CommonName: "Microsoft Windows", Product: "Microsoft® Windows® Operating System"}, ProofBound},
		"no product":              {Code{Trusted: true, Organization: "Discord Inc.", CommonName: "Discord Inc."}, ProofBound},
		"no name":                 {Code{Trusted: true, Product: "Discord", Subject: "Discord Inc."}, ProofBound},
		"mac team without anchor": {Code{Trusted: true, TeamID: "ABCDE12345", Product: "com.example.app"}, ProofBound},
	} {
		if p, ok := PublisherOfCode(c.code, c.proof); ok {
			t.Fatalf("%s: named %+v", name, p)
		}
	}
	anchored := Code{Trusted: true, TeamID: "ABCDE12345", TeamAnchored: true, Product: "com.example.app"}
	if s, ok := PublisherSubject("/Applications/Example.app/Contents/MacOS/Example", anchored, ProofBound); ok && s != "publisher:ABCDE12345/com.example.app" {
		t.Fatalf("anchored team %q", s)
	}
	if _, ok := PublisherSubject("msix:Example_1234", signed, ProofBound); ok {
		t.Fatal("a package family keeps its own subject")
	}
	if _, ok := PublisherSubject("relative.exe", signed, ProofBound); ok {
		t.Fatal("a relative program names no publisher")
	}
}

func TestPublisherRequirementQuotesOnlyItsGrammar(t *testing.T) {
	r, ok := PublisherRequirement("ABCDE12345", "com.example.app")
	if !ok || !strings.HasPrefix(r, `anchor apple generic and identifier "com.example.app" and certificate leaf[subject.OU] = "ABCDE12345" and (`) ||
		!strings.Contains(r, "1.2.840.113635.100.6.1.13") || !strings.Contains(r, "1.2.840.113635.100.6.1.9") {
		t.Fatalf("%q %v", r, ok)
	}
	for _, c := range [][2]string{
		{"ABCDE1234", "com.example.app"},
		{"abcde12345", "com.example.app"},
		{"ABCDE12345", `com.example" or anchor apple`},
		{"ABCDE12345", ".hidden"},
		{"ABCDE12345", ""},
	} {
		if _, ok := PublisherRequirement(c[0], c[1]); ok {
			t.Fatalf("%q %q accepted", c[0], c[1])
		}
	}
}
