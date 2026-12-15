package fileid

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Place is a path as OpenAbstractions holds it once it has entered, from a
// connected program, os.Executable, TEMP, a typed or configured path, a
// stored record or a handle's final path. Text, the spelling stored today,
// and Key, the key stored today, are fixed when the Place is made. ID,
// Final, FinalKey, Same, In and Rel read the volume when asked, and each
// checks again that the path is on a local volume before anything is
// opened. A Place never changes once made. The zero Place is the empty
// path.
type Place struct {
	given   string
	text    string
	key     string
	named   bool
	local   error
	checked bool
	links   Links
}

// PlaceOptions shape PlaceOf.
type PlaceOptions struct {
	// Links is the policy ID reads the file's identity under: the zero
	// value follows local links, and RefuseLinks gives no identity to a path
	// that holds a junction or symbolic link.
	Links Links
	// OffLocal admits a path LocalPath refuses, such as one on a share, as a
	// name: Text and Key answer, every question that would open it answers
	// its *NotLocalPathError, and nothing is opened. Without it PlaceOf
	// refuses such a path.
	OffLocal bool
}

// PlaceOf makes the Place of a path that enters from outside. A relative
// path is made absolute against the working folder; an absolute path is
// cleaned by spelling. Whether the path's volume is local is read once,
// within ctx (LocalPathContext), together with the data-stream refusal of
// OlderPath; a refused path answers its error unless opt.OffLocal admits it
// as a name, and stays refused. Text and Key are read here; nothing on the
// path is opened.
func PlaceOf(ctx context.Context, path string, opt PlaceOptions) (Place, error) {
	if err := ctx.Err(); err != nil {
		return Place{}, err
	}
	if path == "" {
		return Place{}, errors.New("identity: empty path")
	}
	given := path
	if !filepath.IsAbs(given) {
		abs, err := filepath.Abs(given)
		if err != nil {
			return Place{}, err
		}
		given = abs
	}
	// filepath.Abs on Windows calls GetFullPathName, which strips a trailing
	// dot or space from a \\?\ path's names; an absolute path is only cleaned.
	given = filepath.Clean(given)
	local := olderPathContext(ctx, given)
	if local != nil && !opt.OffLocal {
		return Place{}, local
	}
	p := PlaceOfKey(given)
	p.local, p.checked, p.links = local, true, opt.Links
	return p, nil
}

// PlaceOfKey makes the Place of a name read back from a record: the record
// keeps its form, and a spelling stored by an earlier version, such as an
// 8.3 alias or a \\?\ drive path, reads as the spelling stored today. A
// name a record cannot hold as a path, such as a relative one, keeps its
// stored text and is read nowhere. Its volume is checked by each question
// that would open it.
func PlaceOfKey(stored string) Place {
	named := comparableSubjectProgram(stored)
	text := textOf(stored, named)
	return Place{given: stored, text: text, key: keyOf(stored, text), named: named}
}

// textOf is the stored spelling of given: storedSpelling for a name a record
// holds as a path, else given itself.
func textOf(given string, named bool) string {
	if !named {
		return given
	}
	return storedSpelling(given)
}

// PlaceOfHandle makes the Place of the file h holds, from the final path the
// walk read for it: the kernel's one spelling after links and 8.3 aliases,
// with \\?\ kept only for a name that ends in a dot or a space. The walk
// refused every volume LocalPath refuses; each question that opens it
// checks the volume again.
func PlaceOfHandle(h Handle) (Place, error) {
	if h.f == nil || h.id.IsZero() {
		return Place{}, ErrNoFile
	}
	p := PlaceOfKey(h.id.Path())
	p.checked = true
	return p, nil
}

// SubjectPlace is the Place of a subject program as a rule, an agent
// enrollment or a question holds it: an image path in the spelling
// NormalizeSubjectProgram gives, a package family or a box subject. It is
// taken as written and reads nothing.
func SubjectPlace(program string) Place { return Place{given: program} }

// SameSubject answers RIGHTS-R10's question, "is this the program the rule,
// the enrollment or the question names?", for two subjects as SubjectPlace
// holds them. Byte-equal names are one program. A box subject equals only
// its own spelling, and a package family compares by name (SamePathName).
// When both programs exist on a local volume, file identity decides
// (ProgramKey): an 8.3 alias and its long name are one program, two hard
// links of one file are one program, and two names that differ only in
// case, as a case-sensitive folder holds them, are two. When either does
// not exist, holds a junction or symbolic link, or is on a volume LocalPath
// refuses, the names decide (SamePathName), and nothing is opened for a
// refused one. A subject SubjectProgram cannot name never matches. idP and
// idQ give each side's file identity, such as a cached ProgramKey or, for
// a rule that refuses, FollowedProgramKey; nil reads ProgramKey of that
// side. Each is called only when the names differ. Rights, agent
// enrollment and questions decide by SameSubject and by no other
// comparison.
func (p Place) SameSubject(q Place, idP, idQ func() string) bool {
	a, b := p.given, q.given
	// A box subject is one box's name: it equals only its own spelling
	// (identity ID-O1).
	if strings.HasPrefix(a, BoxSubjectPrefix) || strings.HasPrefix(b, BoxSubjectPrefix) {
		return a == b && ValidOneBoxSubject(a)
	}
	if !ValidSubjectProgram(a) || !ValidSubjectProgram(b) {
		return false
	}
	if idP == nil {
		given := a
		idP = func() string { return ProgramKey(given) }
	}
	if idQ == nil {
		given := b
		idQ = func() string { return ProgramKey(given) }
	}
	// Both sides take the fixed alias spelling, which reads no filesystem: a
	// subject stored before that spelling existed compares in it too.
	a, b = aliasSpelling(a), aliasSpelling(b)
	if a == b {
		return true
	}
	if strings.HasPrefix(a, PackagedProgramPrefix) || strings.HasPrefix(b, PackagedProgramPrefix) {
		return SamePathName(a, b)
	}
	ka := idP()
	if ka == "" {
		return SamePathName(a, b)
	}
	kb := idQ()
	if kb == "" {
		return SamePathName(a, b)
	}
	return ka == kb
}

// at is the Place of path for an older function's question, which reads
// only what that question reads: no spelling and no volume until asked.
func at(path string) Place { return Place{given: path} }

// Text answers "how is this path written down?": the spelling stored today,
// NormalizeSubjectProgram of the spelling Win32 opens. An 8.3 alias in an
// existing part expands to its long form, links are not resolved, a \\?\
// drive path keeps its prefix only while a name ends in a dot or a space,
// and on macOS /var, /tmp and /etc take their /private form. A package
// family and a box subject keep their own spelling.
func (p Place) Text() string {
	if p.text == "" && p.given != "" {
		return textOf(p.given, comparableSubjectProgram(p.given))
	}
	return p.text
}

// Key answers "which record or rule is this?": the key stored today. Two
// Places have one key exactly when SamePathName reports their Texts one
// name: on Windows letter case is folded through the system uppercase
// table for every name, also inside a case-sensitive folder, where a.exe
// and A.exe are two files with one Key; elsewhere the bytes decide. Records
// are keyed by Key; two hard links are two keys, and a junction is not
// followed. Rights, agent enrollment and questions decide by SameSubject. An empty or relative path and a box subject key as
// themselves.
func (p Place) Key() string {
	if p.key == "" && p.given != "" {
		return keyOf(p.given, p.Text())
	}
	return p.key
}

// keyOf is the key of given, whose stored spelling is text: an empty or
// relative name and a box subject key as themselves.
func keyOf(given, text string) string {
	if given == "" || !comparableSubjectProgram(given) || strings.HasPrefix(given, BoxSubjectPrefix) {
		return given
	}
	return PathNameKey(text)
}

// sameName answers SameName: both are names a record can hold and their
// stored spellings are one name. A box subject equals only its own spelling.
func (p Place) sameName(q Place) bool {
	if p.given == "" || q.given == "" || !comparableSubjectProgram(p.given) || !comparableSubjectProgram(q.given) {
		return false
	}
	if strings.HasPrefix(p.given, BoxSubjectPrefix) || strings.HasPrefix(q.given, BoxSubjectPrefix) {
		return p.given == q.given
	}
	return SamePathName(p.Text(), q.Text())
}

// Local answers "may identity open this path?": nil for a path on a local
// volume, else the refusal of OlderPath (LocalPath, and on Windows a path
// naming a data stream). It is read on every call from the spelling and the
// volume's type, and opens nothing, so a drive letter that became a share
// after the Place was made is refused. A path PlaceOf refused stays refused.
func (p Place) Local() error {
	if p.checked && p.local != nil {
		return p.local
	}
	return olderPath(p.given)
}

// Final answers "where do links lead?": the part of the path that exists
// replaced by its final path, the kernel's one spelling of it after links,
// junctions and 8.3 aliases, and the part still to be created kept as
// written, each name without the trailing dots and spaces Windows strips
// when it creates one. A refused path (Local) has none.
func (p Place) Final() (string, error) {
	if err := p.Local(); err != nil {
		return "", err
	}
	return resolveExisting(trimCreatedNames(p.given), true)
}

// FinalKey answers "is this the place a lock serialises?": Final keyed as
// PathNameKey keys names. It stays the same as folders on the way are
// created, so work started before and after shares it.
func (p Place) FinalKey() (string, error) {
	final, err := p.Final()
	if err != nil {
		return "", err
	}
	return PathNameKey(final), nil
}

// ID answers "which existing file is this?": the volume serial number and
// file ID, read with links followed, or under RefuseLinks only when no
// component is a junction or symbolic link. A refused path, a file that does
// not exist and one that cannot be read have none, and answer the error.
func (p Place) ID() (string, error) {
	if err := p.Local(); err != nil {
		return "", err
	}
	return p.readID()
}

// readID is ID for a Place whose volume has been checked.
func (p Place) readID() (string, error) {
	if p.links == RefuseLinks {
		return programFileKey(p.given)
	}
	return fileKey(p.given)
}

// entryID is the identity of the entry the path names, read as os.Lstat
// reads it: a link in the last name is keyed itself.
func (p Place) entryID() (string, error) {
	if err := p.Local(); err != nil {
		return "", err
	}
	return entryKey(p.given)
}

// Same answers "are these one file?", existing or not, as the volume
// decides. Both existing: file identity, so an 8.3 alias, a junction and
// its target, and a \\?\ spelling of one path are one file, while two hard
// links of one file are one file too and stay two Keys. One existing and
// the other not: two files. Neither existing: their folders compared the
// same way, and the two last names by the case rule of the nearest existing
// folder, which is asked by creating a name of its own and looking for the
// other. Off a local volume nothing is opened: the two are one only when
// their Texts are equal byte for byte, case never folded, and the refusal
// comes with the answer. A path that cannot be read answers false with the
// error. Rights, agent enrollment and questions decide by SameSubject.
func (p Place) Same(q Place) (bool, error) {
	return p.same(q, func(a, b Place) bool { return a.Text() == b.Text() })
}

// same is Same with offLocal answering for two Places when either volume is
// refused.
func (p Place) same(q Place, offLocal func(a, b Place) bool) (bool, error) {
	a, b := p.given, q.given
	if a == "" || b == "" {
		return a == b, nil
	}
	if abs, err := filepath.Abs(a); err == nil {
		a = abs
	}
	if abs, err := filepath.Abs(b); err == nil {
		b = abs
	}
	a, b = filepath.Clean(a), filepath.Clean(b)
	if a == b {
		return true, nil
	}
	pa, pb := at(a), at(b)
	if err := pa.Local(); err != nil {
		return offLocal(PlaceOfKey(a), PlaceOfKey(b)), err
	}
	if err := pb.Local(); err != nil {
		return offLocal(PlaceOfKey(a), PlaceOfKey(b)), err
	}
	return samePath(a, b)
}

// sameFile answers SameFile: both exist and have one identity, links
// followed. Both volumes are checked before either file is read.
func (p Place) sameFile(q Place) (bool, error) {
	if err := p.Local(); err != nil {
		return false, err
	}
	if err := q.Local(); err != nil {
		return false, err
	}
	ka, err := p.readID()
	if err != nil {
		return false, err
	}
	kb, err := q.readID()
	if err != nil {
		return false, err
	}
	return ka == kb, nil
}

// In answers "does this lie inside folder on the volume?", as Rel does.
func (p Place) In(folder Place) (bool, error) {
	_, in, err := p.Rel(folder)
	return in, err
}

// Rel answers "where below folder does this lie?": the remainder below
// folder, with the platform's separators, when the path lies strictly
// inside it. An existing folder decides by file identity (within). A folder
// that does not exist yet holds only a path spelled exactly below it, no
// case folded. The error tells "not answered" from "outside": a refused
// path or folder answers its *NotLocalPathError and is never opened, a
// volume that did not answer its *LocalityUnknownError, and an existing
// folder that could not be read its read error.
func (p Place) Rel(folder Place) (string, bool, error) {
	rel, inside, err := p.within(folder)
	if err == nil || errors.Is(err, ErrNotLocalPath) || errors.Is(err, ErrLocalityUnknown) {
		return rel, inside, err
	}
	// within checked both volumes, so folder passed its locality and stream
	// guards here.
	if _, lerr := os.Lstat(folder.given); !errors.Is(lerr, fs.ErrNotExist) {
		return "", false, err
	}
	prefix := strings.TrimRight(filepath.Clean(folder.given), `/`+string(filepath.Separator)) + string(filepath.Separator)
	rest, ok := strings.CutPrefix(filepath.Clean(p.given), prefix)
	if !ok || rest == "" {
		return "", false, nil
	}
	return rest, true, nil
}

// within answers WithinRel: folder must exist; the deepest existing folder
// above the path is resolved through links, so a file reached through a
// junction counts where it is, and each parent of the resolved path is
// compared with folder by file identity. The path and the folders still to
// be created on the way to it keep their names.
func (p Place) within(folder Place) (string, bool, error) {
	if err := folder.Local(); err != nil {
		return "", false, err
	}
	if err := p.Local(); err != nil {
		return "", false, err
	}
	target, err := fileKey(folder.given)
	if err != nil {
		return "", false, err
	}
	resolved, err := resolveExisting(p.given, false)
	if err != nil {
		return "", false, err
	}
	for d := filepath.Dir(resolved); ; d = filepath.Dir(d) {
		if key, err := fileKey(d); err == nil && key == target {
			rel := strings.TrimLeft(resolved[len(d):], `/`+string(filepath.Separator))
			return rel, rel != "", nil
		}
		if filepath.Dir(d) == d {
			return "", false, nil
		}
	}
}

// olderPathContext is olderPath with the volume's answer bounded by ctx.
func olderPathContext(ctx context.Context, path string) error {
	if err := LocalPathContext(ctx, path); err != nil {
		return err
	}
	if streamSpelling(path) {
		return &NotLocalPathError{Path: path, Reason: "it names a data stream"}
	}
	return nil
}
