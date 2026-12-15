package identity

import (
	"strconv"
	"strings"
)

// FileVersion is a program's own version: on Windows the FileVersion of its
// VS_FIXEDFILEINFO, four 16-bit parts compared in order.
type FileVersion [4]uint16

// Compare is -1, 0 or 1 as v is lower than, equal to or higher than w.
func (v FileVersion) Compare(w FileVersion) int {
	for i := range v {
		switch {
		case v[i] < w[i]:
			return -1
		case v[i] > w[i]:
			return 1
		}
	}
	return 0
}

func (v FileVersion) String() string {
	return strconv.Itoa(int(v[0])) + "." + strconv.Itoa(int(v[1])) + "." + strconv.Itoa(int(v[2])) + "." + strconv.Itoa(int(v[3]))
}

// ParseFileVersion reads three or four dot-separated decimal parts, each
// 0 to 65535 with no sign, space or leading zero; a missing fourth part is
// 0. Anything else does not parse: such a version is never higher and never
// meets a floor.
func ParseFileVersion(text string) (FileVersion, bool) {
	parts := strings.Split(text, ".")
	if len(parts) != 3 && len(parts) != 4 {
		return FileVersion{}, false
	}
	var v FileVersion
	for i, part := range parts {
		if part == "" || len(part) > 5 || len(part) > 1 && part[0] == '0' {
			return FileVersion{}, false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return FileVersion{}, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n > 0xffff {
			return FileVersion{}, false
		}
		v[i] = uint16(n)
	}
	return v, true
}
