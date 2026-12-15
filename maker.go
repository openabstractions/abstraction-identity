package identity

import "strings"

// makerPrefix and devMakerPrefix begin a maker's one spelling.
const (
	makerPrefix    = "maker:"
	devMakerPrefix = "dev-maker:"
)

// Maker is who signed a program, without its product: the Authenticode
// signer's subject attributes on Windows, the Apple team on macOS, or a
// listed development key. It is
// never a rights subject: no rule is written for it, and it never widens a
// publisher subject. Rights compares it to tell an update by the same maker
// at one path from a program by someone else.
type Maker struct {
	Organization string
	CommonName   string
	Country      string
	State        string
	Locality     string
	SerialNumber string
	Jurisdiction string
	Team         string
	Dev          string
}

// String is the maker's one spelling, and false when a part is outside the
// publisher grammar: maker:<O>;<CN>;<C>;<ST>;<L>;<serialNumber>;<jurisdiction> on
// Windows, maker:<team> on macOS and dev-maker:<key> for a development key,
// each part escaped.
func (m Maker) String() (string, bool) {
	esc := escapePublisherPart
	switch {
	case m.Dev != "":
		if !publisherPart(m.Dev) || m.Team != "" || m.CommonName != "" || m.Organization != "" || m.Country != "" || m.State != "" || m.Locality != "" || m.SerialNumber != "" || m.Jurisdiction != "" {
			return "", false
		}
		return devMakerPrefix + esc(m.Dev), true
	case m.Team != "":
		if !validTeamID(m.Team) || m.CommonName != "" || m.Organization != "" || m.Country != "" || m.State != "" || m.Locality != "" || m.SerialNumber != "" || m.Jurisdiction != "" {
			return "", false
		}
		return makerPrefix + m.Team, true
	case m.CommonName != "":
		if !publisherPart(m.CommonName) || !optionalPart(m.Organization) || !optionalPart(m.Country) || !optionalPart(m.State) || !optionalPart(m.Locality) ||
			!optionalPart(m.SerialNumber) || !optionalPart(m.Jurisdiction) {
			return "", false
		}
		return makerPrefix + strings.Join([]string{esc(m.Organization), esc(m.CommonName), esc(m.Country), esc(m.State), esc(m.Locality), esc(m.SerialNumber),
			esc(m.Jurisdiction)}, ";"), true
	}
	return "", false
}

// IsMaker reports a value spelled as a maker, well formed or not: it begins
// with maker: or dev-maker:, whatever its case.
func IsMaker(s string) bool {
	return hasPrefixFold(s, makerPrefix) || hasPrefixFold(s, devMakerPrefix)
}

// hasPrefixFold reports whether s begins with the ASCII prefix in any case.
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// ParseMaker reads a maker. It accepts exactly the spellings String gives.
func ParseMaker(s string) (Maker, bool) {
	var m Maker
	if rest, ok := strings.CutPrefix(s, devMakerPrefix); ok {
		v, ok := unescapePublisherPart(rest)
		if !ok {
			return Maker{}, false
		}
		m = Maker{Dev: v}
	} else if rest, ok := strings.CutPrefix(s, makerPrefix); ok {
		parts := strings.Split(rest, ";")
		values := make([]string, 0, len(parts))
		for _, part := range parts {
			v, ok := unescapePublisherPart(part)
			if !ok {
				return Maker{}, false
			}
			values = append(values, v)
		}
		switch len(values) {
		case 1:
			m = Maker{Team: values[0]}
		case 7:
			m = Maker{Organization: values[0], CommonName: values[1], Country: values[2], State: values[3], Locality: values[4], SerialNumber: values[5],
				Jurisdiction: values[6]}
		default:
			return Maker{}, false
		}
	} else {
		return Maker{}, false
	}
	if again, ok := m.String(); !ok || again != s {
		return Maker{}, false
	}
	return m, true
}

// Name is the maker's name as a person reads it: the organisation, else the
// common name, else the team id.
func (m Maker) Name() string {
	switch {
	case m.Dev != "":
		return m.Dev + " (development)"
	case m.Organization != "":
		return m.Organization
	case m.CommonName != "":
		return m.CommonName
	}
	return "team " + m.Team
}

// Maker is the maker of a publisher. A publisher subject holds no state or
// locality, so its maker has none: compare it WithoutPlace.
func (p Publisher) Maker() Maker {
	return Maker{Organization: p.Organization, CommonName: p.CommonName, Country: p.Country, SerialNumber: p.SerialNumber,
		Jurisdiction: p.Jurisdiction, Team: p.Team, Dev: p.Dev}
}

// MakerOfCode is the maker a code identity names, with PublisherOfCode's
// eligibility apart from the product: a signature the platform accepted at
// ProofBound, not through a Windows system catalog, with a common name on
// Windows, anchored to Apple on macOS (TeamAnchored), or a development key
// while its entry is listed.
func MakerOfCode(code Code, proof Proof) (Maker, bool) {
	if proof != ProofBound || !code.Trusted || code.Catalog {
		return Maker{}, false
	}
	var m Maker
	switch {
	case code.DevPublisher != "":
		if !devKeyListed(code.DevKeyID, code.DevPublisher) {
			return Maker{}, false
		}
		m = Maker{Dev: code.DevPublisher}
	case code.TeamAnchored:
		m = Maker{Team: code.TeamID}
	case code.CommonName != "":
		m = Maker{Organization: code.Organization, CommonName: code.CommonName, Country: code.Country, State: code.State, Locality: code.Locality,
			SerialNumber: code.SerialNumber, Jurisdiction: code.Jurisdiction}
	default:
		return Maker{}, false
	}
	if _, ok := m.String(); !ok {
		return Maker{}, false
	}
	return m, true
}

// WithoutPlace is m without its state and locality: the parts a publisher
// subject holds.
func (m Maker) WithoutPlace() Maker {
	m.State, m.Locality = "", ""
	return m
}
