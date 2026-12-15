package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/openabstractions/abstraction-identity/go/trustedpath"
)

// DevKey is one entry of the machine's development trust list: a public key
// an administrator trusts to sign development builds for Publisher.
type DevKey struct {
	// KeyID is the lowercase hex SHA-256 of PublicKey.
	KeyID string
	// Platform is windows, darwin or linux.
	Platform string
	// PublicKey is the leaf certificate's DER on Windows and macOS, and the
	// 32-byte Ed25519 key on Linux.
	PublicKey []byte
	// Publisher is the publisher the key stands for, the <publisher> part of
	// dev-publisher:<publisher>/<product>.
	Publisher string
	// Created and CreatedBy are display data and grant nothing.
	Created   time.Time
	CreatedBy string
}

// MaxDevTrustEntryBytes bounds one entry file.
const MaxDevTrustEntryBytes = 16 << 10

// devTrustFormat is the entry format this package reads and writes.
const devTrustFormat = 1

var (
	devTrustPublisher = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 ._:-]{0,126}[A-Za-z0-9])?$`)
	devTrustKeyID     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	devTrustFields    = []string{"created", "created_by", "format", "key_id", "platform", "public_key", "publisher"}
)

// devTrustEntry is an entry file's JSON.
type devTrustEntry struct {
	Format    int    `json:"format"`
	KeyID     string `json:"key_id"`
	Platform  string `json:"platform"`
	PublicKey string `json:"public_key"`
	Publisher string `json:"publisher"`
	Created   string `json:"created"`
	CreatedBy string `json:"created_by"`
}

// DecodeDevTrustEntry reads one entry file's bytes, named name, as the entry
// of a list read on platform. It refuses an entry with a missing or unknown
// field, another format, a key id that is not the public key's SHA-256 or
// the file's name, another platform, a publisher outside the publisher
// grammar, a certificate without code-signing usage, or an Ed25519 key of
// the wrong size.
func DecodeDevTrustEntry(name string, raw []byte, platform string) (DevKey, error) {
	if len(raw) > MaxDevTrustEntryBytes {
		return DevKey{}, errors.New("dev trust entry is larger than 16 KiB")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return DevKey{}, fmt.Errorf("dev trust entry: %w", err)
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, devTrustFields) {
		return DevKey{}, fmt.Errorf("dev trust entry fields %v, want %v", keys, devTrustFields)
	}
	var e devTrustEntry
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return DevKey{}, fmt.Errorf("dev trust entry: %w", err)
	}
	if e.Format != devTrustFormat {
		return DevKey{}, fmt.Errorf("dev trust entry format %d", e.Format)
	}
	if e.Platform != platform {
		return DevKey{}, fmt.Errorf("dev trust entry for %q read on %q", e.Platform, platform)
	}
	if !devTrustPublisher.MatchString(e.Publisher) {
		return DevKey{}, fmt.Errorf("dev trust entry publisher %q", e.Publisher)
	}
	key, err := base64.StdEncoding.DecodeString(e.PublicKey)
	if err != nil || len(key) == 0 {
		return DevKey{}, errors.New("dev trust entry public key is not base64")
	}
	sum := sha256.Sum256(key)
	id := hex.EncodeToString(sum[:])
	if e.KeyID != id || name != id+".json" {
		return DevKey{}, fmt.Errorf("dev trust entry %s: key id %s, public key %s", name, e.KeyID, id)
	}
	if err := checkDevPublicKey(platform, key); err != nil {
		return DevKey{}, err
	}
	created, err := time.Parse(time.RFC3339, e.Created)
	if err != nil || !strings.HasSuffix(e.Created, "Z") {
		return DevKey{}, fmt.Errorf("dev trust entry created %q", e.Created)
	}
	if len(e.CreatedBy) > 256 {
		return DevKey{}, errors.New("dev trust entry created_by is longer than 256 bytes")
	}
	return DevKey{KeyID: id, Platform: e.Platform, PublicKey: key, Publisher: e.Publisher, Created: created.UTC(), CreatedBy: e.CreatedBy}, nil
}

// EncodeDevTrustEntry is the entry file's bytes for k, and its file name.
func EncodeDevTrustEntry(k DevKey) (string, []byte, error) {
	sum := sha256.Sum256(k.PublicKey)
	id := hex.EncodeToString(sum[:])
	raw, err := json.MarshalIndent(devTrustEntry{
		Format:    devTrustFormat,
		KeyID:     id,
		Platform:  k.Platform,
		PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey),
		Publisher: k.Publisher,
		Created:   k.Created.UTC().Format(time.RFC3339),
		CreatedBy: k.CreatedBy,
	}, "", "  ")
	if err != nil {
		return "", nil, err
	}
	raw = append(raw, '\n')
	if _, err := DecodeDevTrustEntry(id+".json", raw, k.Platform); err != nil {
		return "", nil, err
	}
	return id + ".json", raw, nil
}

// checkDevPublicKey checks the public key's form for platform: a certificate
// with code-signing usage on Windows and macOS, a 32-byte Ed25519 key on
// Linux.
func checkDevPublicKey(platform string, key []byte) error {
	switch platform {
	case "linux":
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("dev trust entry Ed25519 key has %d bytes", len(key))
		}
		return nil
	case "windows", "darwin":
		cert, err := x509.ParseCertificate(key)
		if err != nil {
			return fmt.Errorf("dev trust entry certificate: %w", err)
		}
		if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
			return errors.New("dev trust entry certificate has no code-signing usage")
		}
		return nil
	}
	return fmt.Errorf("dev trust entry platform %q", platform)
}

// ReadDevTrust reads the development trust list in folder. It reads only
// <key-id>.json files, in a folder trustedpath.CheckFolderWithin passes,
// each only when trustedpath.CheckFile passes for it and every folder above
// it with MachineOwners, and skips every other file and
// each entry that fails DecodeDevTrustEntry with one log line. A missing
// folder is the empty list. A folder that fails the administrator-only
// check is the empty list and an error.
func ReadDevTrust(folder string) ([]DevKey, error) {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := trustedpath.CheckFolderWithin(folder, trustedpath.MachineOwners()); err != nil {
		return nil, fmt.Errorf("dev trust list folder is not administrator-only: %w", err)
	}
	var keys []DevKey
	for _, e := range entries {
		name := e.Name()
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !devTrustKeyID.MatchString(id) || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(folder, name)
		if err := trustedpath.CheckFile(path, trustedpath.MachineOwners()); err != nil {
			slog.Warn("identity: dev trust entry is not administrator-only", "entry", path, "error", err)
			continue
		}
		raw, err := readLimited(path, MaxDevTrustEntryBytes)
		if err != nil {
			slog.Warn("identity: dev trust entry unreadable", "entry", path, "error", err)
			continue
		}
		key, err := DecodeDevTrustEntry(name, raw, runtime.GOOS)
		if err != nil {
			slog.Warn("identity: dev trust entry refused", "entry", path, "error", err)
			continue
		}
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b DevKey) int { return strings.Compare(a.KeyID, b.KeyID) })
	return keys, nil
}

// readLimited reads at most limit bytes of path, and refuses a longer file.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return raw, nil
}

// listedDevKey is the trust list entry for the signing certificate leaf
// (its DER) on platform, when the list holds it and the certificate is
// valid at now with code-signing usage.
func listedDevKey(leaf []byte, platform string, now time.Time) (DevKey, bool) {
	if len(leaf) == 0 {
		return DevKey{}, false
	}
	sum := sha256.Sum256(leaf)
	id := hex.EncodeToString(sum[:])
	keys, _ := DevTrustKeys()
	for _, key := range keys {
		if key.KeyID != id || key.Platform != platform || !bytes.Equal(key.PublicKey, leaf) {
			continue
		}
		cert, err := x509.ParseCertificate(leaf)
		if err != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
			return DevKey{}, false
		}
		return key, true
	}
	return DevKey{}, false
}

// devKeyListed reports that the trust list still holds the entry keyID
// for publisher.
func devKeyListed(keyID, publisher string) bool {
	keys, _ := DevTrustKeys()
	for _, key := range keys {
		if key.KeyID == keyID && key.Publisher == publisher {
			return true
		}
	}
	return false
}

// DevKeyRequirement is the macOS code requirement a program signed with
// the listed development key key meets: signing identifier identifier and
// a leaf certificate whose SHA-1 is that of the key's certificate. The
// operating system checks it on the code itself. False for an identifier
// outside the grammar the requirement quotes, a key of another platform, or
// a certificate outside its validity or without code-signing usage at now.
func DevKeyRequirement(key DevKey, identifier string, now time.Time) (string, bool) {
	if key.Platform != "darwin" || !validBundleID(identifier) {
		return "", false
	}
	cert, err := x509.ParseCertificate(key.PublicKey)
	if err != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return "", false
	}
	sum := sha1.Sum(key.PublicKey)
	return `identifier "` + identifier + `" and certificate leaf = H"` + hex.EncodeToString(sum[:]) + `"`, true
}
