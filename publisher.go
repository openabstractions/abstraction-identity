package identity

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// PublisherSubjectPrefix begins a publisher subject (ID-G1): the program a
// signed application's rights are kept for across its updates, as
// publisher:<publisher>/<product>.
const PublisherSubjectPrefix = "publisher:"

// DevPublisherSubjectPrefix begins a development publisher subject:
// the program a development key on the machine's trust list signed, as
// dev-publisher:<publisher>/<product>. It never equals a release subject.
const DevPublisherSubjectPrefix = "dev-publisher:"

// IsPublisherSubject reports a subject spelled as a release or a
// development publisher subject.
func IsPublisherSubject(s string) bool {
	return strings.HasPrefix(s, PublisherSubjectPrefix) || strings.HasPrefix(s, DevPublisherSubjectPrefix)
}

// MaxPublisherPart bounds each part of a publisher subject in bytes, before
// escaping: the organisation, the common name, the team id and the product.
const MaxPublisherPart = 256

var (
	oidOrganization = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidCommonName   = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidCountry      = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidSerialNumber = asn1.ObjectIdentifier{2, 5, 4, 5}
	oidLocality     = asn1.ObjectIdentifier{2, 5, 4, 7}
	oidState        = asn1.ObjectIdentifier{2, 5, 4, 8}
	// oidJurisdiction is jurisdictionOfIncorporationCountryName, which an
	// extended-validation certificate carries.
	oidJurisdiction = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}
)

// leafSubject is the identifying part of an Authenticode leaf certificate's
// subject: the organisation and common name, and the country, registration
// number and jurisdiction that tell two companies of one name apart, with the
// state and locality a maker carries.
type leafSubject struct {
	organization, commonName, country, serialNumber, jurisdiction string
	state, locality                                               string
}

// subjectSigner reads a leafSubject out of a certificate subject's DER bytes
// (an X.501 Name). A subject that does not parse, that has trailing bytes,
// that has no common name, or that carries one of the five attributes more
// than once or as a value that is not a string names no signer: an
// ambiguous subject names no publisher.
func subjectSigner(der []byte) (leafSubject, bool) {
	var name pkix.RDNSequence
	rest, err := asn1.Unmarshal(der, &name)
	if err != nil || len(rest) != 0 {
		return leafSubject{}, false
	}
	var out leafSubject
	fields := []struct {
		oid  asn1.ObjectIdentifier
		into *string
		seen bool
	}{{oid: oidOrganization, into: &out.organization}, {oid: oidCommonName, into: &out.commonName}, {oid: oidCountry, into: &out.country},
		{oid: oidSerialNumber, into: &out.serialNumber}, {oid: oidJurisdiction, into: &out.jurisdiction},
		{oid: oidState, into: &out.state}, {oid: oidLocality, into: &out.locality}}
	for _, set := range name {
		for _, attribute := range set {
			for i := range fields {
				if !attribute.Type.Equal(fields[i].oid) {
					continue
				}
				value, isString := attribute.Value.(string)
				if !isString || fields[i].seen {
					return leafSubject{}, false
				}
				*fields[i].into, fields[i].seen = value, true
			}
		}
	}
	if out.commonName == "" {
		return leafSubject{}, false
	}
	return out, true
}

// publisherPart reports whether v may be one part of a publisher subject:
// valid UTF-8 of 1..MaxPublisherPart bytes, without control, format or line
// and paragraph separator characters, the replacement character, or space at
// either end. Format characters include the bidirectional overrides, which
// would let a name display as another.
func publisherPart(v string) bool {
	if v == "" || len(v) > MaxPublisherPart || !utf8.ValidString(v) || strings.TrimSpace(v) != v {
		return false
	}
	for _, r := range v {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// validTeamID reports an Apple team identifier: ten uppercase ASCII letters
// and digits.
func validTeamID(team string) bool {
	if len(team) != 10 {
		return false
	}
	for i := 0; i < len(team); i++ {
		c := team[i]
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// validBundleID reports a signing identifier a code requirement can quote
// without escaping: 1..MaxPublisherPart bytes of ASCII letters, digits, '.',
// '-' and '_', beginning with a letter or digit.
func validBundleID(id string) bool {
	if id == "" || len(id) > MaxPublisherPart {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '-' && c != '_') {
			return false
		}
	}
	return true
}

// PublisherRequirement is the macOS code requirement a publisher subject
// rests on (ID-G2): the code is signed through Apple's anchor with a
// Developer ID or Mac App Store certificate, its leaf certificate's OU is
// team and its signing identifier is identifier. A team id the signer wrote
// into a self-signed certificate, and a development certificate, do not
// satisfy it. False for a team or identifier outside the grammar the
// requirement quotes.
func PublisherRequirement(team, identifier string) (string, bool) {
	if !validTeamID(team) || !validBundleID(identifier) {
		return "", false
	}
	return `anchor apple generic and identifier "` + identifier + `" and certificate leaf[subject.OU] = "` + team + `"` +
		` and ((certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate 1[field.1.2.840.113635.100.6.2.6]) or certificate leaf[field.1.2.840.113635.100.6.1.9])`, true
}

// escapePublisherPart escapes the three bytes the grammar uses: '%', '/' and
// ';'. Every other byte stands as itself.
var (
	publisherEscaper   = strings.NewReplacer("%", "%25", "/", "%2F", ";", "%3B")
	publisherUnescaper = strings.NewReplacer("%25", "%", "%2F", "/", "%3B", ";")
)

func escapePublisherPart(v string) string {
	return publisherEscaper.Replace(v)
}

// unescapePublisherPart reverses escapePublisherPart. False for an escape
// other than the three, for a '/' or ';' that stands unescaped, and for a
// spelling escapePublisherPart would not give.
func unescapePublisherPart(v string) (string, bool) {
	if strings.ContainsAny(v, "/;") {
		return "", false
	}
	out := publisherUnescaper.Replace(v)
	if escapePublisherPart(out) != v {
		return "", false
	}
	return out, true
}

// Publisher is the publisher and product a publisher subject names.
type Publisher struct {
	// Organization, CommonName, Country, SerialNumber and Jurisdiction are
	// the Authenticode signer's subject attributes on Windows (O, CN, C,
	// serialNumber and jurisdictionOfIncorporationCountryName); only
	// CommonName is required. Team is the Apple team id on macOS. Exactly
	// one of CommonName and Team is set.
	Organization string
	CommonName   string
	Country      string
	SerialNumber string
	Jurisdiction string
	Team         string
	// Dev is the publisher a development trust list entry names.
	// When it is set, no signer attribute and no team is.
	Dev string
	// Product is the signed ProductName on Windows and the bundle id on
	// macOS. OriginalName is the signed OriginalFilename on Windows, which
	// tells a publisher's programs of one product apart, and empty on macOS.
	Product      string
	OriginalName string
}

// optionalPart reports an empty part or a valid one.
func optionalPart(v string) bool { return v == "" || publisherPart(v) }

// Subject is the publisher subject p names, and false when a part is outside
// the grammar. On Windows it is
// publisher:<O>;<CN>;<C>;<serialNumber>;<jurisdiction>/<ProductName>;<OriginalFilename>
// and on macOS publisher:<team>/<bundle id>, each part escaped.
func (p Publisher) Subject() (string, bool) {
	if !publisherPart(p.Product) {
		return "", false
	}
	esc := escapePublisherPart
	switch {
	case p.Dev != "":
		if !publisherPart(p.Dev) || p.Team != "" || p.CommonName != "" || p.Organization != "" || p.Country != "" || p.SerialNumber != "" || p.Jurisdiction != "" || !optionalPart(p.OriginalName) {
			return "", false
		}
		subject := DevPublisherSubjectPrefix + esc(p.Dev) + "/" + esc(p.Product)
		if p.OriginalName != "" {
			subject += ";" + esc(p.OriginalName)
		}
		return subject, true
	case p.Team != "" && p.CommonName == "" && p.Organization == "" && p.Country == "" && p.SerialNumber == "" && p.Jurisdiction == "" && p.OriginalName == "":
		if !validTeamID(p.Team) || !validBundleID(p.Product) {
			return "", false
		}
		return PublisherSubjectPrefix + p.Team + "/" + p.Product, true
	case p.Team == "" && p.CommonName != "":
		if !publisherPart(p.CommonName) || !publisherPart(p.OriginalName) || !optionalPart(p.Organization) || !optionalPart(p.Country) ||
			!optionalPart(p.SerialNumber) || !optionalPart(p.Jurisdiction) {
			return "", false
		}
		return PublisherSubjectPrefix + strings.Join([]string{esc(p.Organization), esc(p.CommonName), esc(p.Country), esc(p.SerialNumber), esc(p.Jurisdiction)}, ";") +
			"/" + esc(p.Product) + ";" + esc(p.OriginalName), true
	}
	return "", false
}

// ParsePublisherSubject reads a publisher subject. It accepts exactly the
// spellings Publisher.Subject gives.
func ParsePublisherSubject(s string) (Publisher, bool) {
	if rest, ok := strings.CutPrefix(s, DevPublisherSubjectPrefix); ok {
		return parseDevPublisherSubject(s, rest)
	}
	rest, ok := strings.CutPrefix(s, PublisherSubjectPrefix)
	if !ok {
		return Publisher{}, false
	}
	publisher, product, ok := strings.Cut(rest, "/")
	if !ok {
		return Publisher{}, false
	}
	signer, products := strings.Split(publisher, ";"), strings.Split(product, ";")
	parts := make([]string, 0, len(signer)+len(products))
	for _, part := range append(signer, products...) {
		v, ok := unescapePublisherPart(part)
		if !ok {
			return Publisher{}, false
		}
		parts = append(parts, v)
	}
	var p Publisher
	switch {
	case len(signer) == 1 && len(products) == 1:
		p = Publisher{Team: parts[0], Product: parts[1]}
	case len(signer) == 5 && len(products) == 2:
		p = Publisher{Organization: parts[0], CommonName: parts[1], Country: parts[2], SerialNumber: parts[3], Jurisdiction: parts[4], Product: parts[5], OriginalName: parts[6]}
	default:
		return Publisher{}, false
	}
	if again, ok := p.Subject(); !ok || again != s {
		return Publisher{}, false
	}
	return p, true
}

// parseDevPublisherSubject reads the part of a development publisher
// subject after its prefix: <publisher>/<product>, and on Windows
// ;<OriginalFilename> after the product.
func parseDevPublisherSubject(s, rest string) (Publisher, bool) {
	dev, product, ok := strings.Cut(rest, "/")
	if !ok {
		return Publisher{}, false
	}
	products := strings.Split(product, ";")
	if len(products) > 2 {
		return Publisher{}, false
	}
	parts := make([]string, 0, 3)
	for _, part := range append([]string{dev}, products...) {
		v, ok := unescapePublisherPart(part)
		if !ok {
			return Publisher{}, false
		}
		parts = append(parts, v)
	}
	p := Publisher{Dev: parts[0], Product: parts[1]}
	if len(parts) == 3 {
		p.OriginalName = parts[2]
	}
	if again, ok := p.Subject(); !ok || again != s {
		return Publisher{}, false
	}
	return p, true
}

// ValidPublisherSubject reports a publisher subject in its one spelling.
func ValidPublisherSubject(s string) bool {
	_, ok := ParsePublisherSubject(s)
	return ok
}

// Name is the publisher's name as a person reads it: the organisation, else
// the common name, else the team id.
func (p Publisher) Name() string {
	switch {
	case p.Dev != "":
		return p.Dev + " (development)"
	case p.Organization != "":
		return p.Organization
	case p.CommonName != "":
		return p.CommonName
	}
	return "team " + p.Team
}

// PublisherOfCode is the publisher a code identity names when it is
// eligible for a publisher subject (ID-G1), and false otherwise. Eligible is
// a signature the platform accepted at ProofBound, not through a Windows
// system catalog, naming a product and on Windows its signed OriginalFilename,
// and on macOS anchored to Apple
// (TeamAnchored). A catalog names the operating system's files, which share
// one signer and one product, so a rule for one would cover them all.
func PublisherOfCode(code Code, proof Proof) (Publisher, bool) {
	if proof != ProofBound || !code.Trusted || code.Catalog {
		return Publisher{}, false
	}
	var p Publisher
	switch {
	case code.DevPublisher != "":
		// A development key stands only while its entry is on the list.
		if !devKeyListed(code.DevKeyID, code.DevPublisher) {
			return Publisher{}, false
		}
		p = Publisher{Dev: code.DevPublisher, Product: code.Product, OriginalName: code.OriginalName}
	case code.TeamAnchored:
		p = Publisher{Team: code.TeamID, Product: code.Product}
	case code.CommonName != "":
		p = Publisher{Organization: code.Organization, CommonName: code.CommonName, Country: code.Country, SerialNumber: code.SerialNumber,
			Jurisdiction: code.Jurisdiction, Product: code.Product, OriginalName: code.OriginalName}
	default:
		return Publisher{}, false
	}
	if _, ok := p.Subject(); !ok {
		return Publisher{}, false
	}
	return p, true
}

// PublisherSubject is the publisher subject of program, a clean absolute
// path, when code is eligible (PublisherOfCode) and the program runs no
// foreign code (ClassifyProgram: a shared interpreter, an application's own
// interpreter, an Electron image with RunAsNode on, a Bun image honouring
// BUN_BE_BUN, or a macOS signature allowing injected libraries). Code that
// can run as the program without its publisher shipping it receives no
// publisher's rights. A packaged or boxed program keeps its own subject, and
// so does a program under the Windows directory, which shares its signer and
// product with every other program of the operating system.
func PublisherSubject(program string, code Code, proof Proof) (string, bool) {
	subject, ok := SignedPublisherSubject(program, code, proof)
	if !ok || ClassifyProgram(program, code).RunsForeignCode {
		return "", false
	}
	return subject, true
}

// SignedPublisherSubject is the publisher subject program's verified
// signature names: PublisherSubject's checks without its foreign-code
// exclusion. A packaged or boxed program, a program under the Windows
// directory and a signature PublisherOfCode does not accept name none. It
// is evidence that a program is the same signed app, and it never decides
// as a subject by itself.
func SignedPublisherSubject(program string, code Code, proof Proof) (string, bool) {
	if !filepath.IsAbs(program) || strings.HasPrefix(program, PackagedProgramPrefix) || strings.HasPrefix(program, BoxSubjectPrefix) {
		return "", false
	}
	p, ok := PublisherOfCode(code, proof)
	if !ok || operatingSystemProgram(program) {
		return "", false
	}
	return p.Subject()
}

// PublisherSubjectOf is PublisherSubject for a peer: its subject program at
// ProofBound, which must be a plain path, and its code identity.
func PublisherSubjectOf(p *Peer) (string, bool) {
	program, code, proof, ok := peerSignedProgram(p)
	if !ok {
		return "", false
	}
	return PublisherSubject(program, code, proof)
}

// SignedPublisherSubjectOf is SignedPublisherSubject for a peer, read as
// PublisherSubjectOf reads it.
func SignedPublisherSubjectOf(p *Peer) (string, bool) {
	program, code, proof, ok := peerSignedProgram(p)
	if !ok {
		return "", false
	}
	return SignedPublisherSubject(program, code, proof)
}

// peerSignedProgram is a peer's subject program at ProofBound, which must
// be a plain path, and its code identity.
func peerSignedProgram(p *Peer) (string, Code, Proof, bool) {
	if p == nil {
		return "", Code{}, 0, false
	}
	program, err := SubjectProgram(p, ProofBound)
	if err != nil || !filepath.IsAbs(program) {
		return "", Code{}, 0, false
	}
	code, proof := p.Code.Get()
	return program, code, proof, true
}

// ProgramStamp is the FileStamp of the local regular file at program, read
// by the file's name where the platform can (pathStamp) and else through a
// handle it opens and closes, and "" when the file cannot be read as one. It
// compares only for equality: an unchanged stamp is the same file with the
// same size and change time.
func ProgramStamp(program string) string {
	if stamp, ok := pathStamp(program); ok {
		return stamp
	}
	f, _, stamp, ok := openStamped(program)
	if !ok {
		return ""
	}
	f.Close()
	return stamp
}
