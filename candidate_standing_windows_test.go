//go:build windows

package identity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCandidateImageStanding reads the programs a build signed with its
// development key, named in the JSON file OA_CANDIDATE_IMAGES
// ({"entry": <trust entry file>, "files": [<absolute exe paths>],
// "report": <file>}), and decides each one's standing as a machine whose
// trust list holds that entry would. Each program must stand as
// dev-publisher:<publisher>/<product>. The report holds one line per program.
func TestCandidateImageStanding(t *testing.T) {
	list := os.Getenv("OA_CANDIDATE_IMAGES")
	if list == "" {
		t.Skip("OA_CANDIDATE_IMAGES names no candidate")
	}
	raw, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	var candidate struct {
		Entry  string   `json:"entry"`
		Files  []string `json:"files"`
		Report string   `json:"report"`
	}
	if err := json.Unmarshal(raw, &candidate); err != nil || candidate.Entry == "" || len(candidate.Files) == 0 {
		t.Fatalf("candidate list %s: %v", list, err)
	}
	body, err := os.ReadFile(candidate.Entry)
	if err != nil {
		t.Fatal(err)
	}
	var named struct {
		KeyID string `json:"key_id"`
	}
	if err := json.Unmarshal(body, &named); err != nil {
		t.Fatal(err)
	}
	key, err := DecodeDevTrustEntry(named.KeyID+".json", body, "windows")
	if err != nil {
		t.Fatal(err)
	}
	devTrust.mu.Lock()
	savedFolder, savedKeys, savedUnwatched := devTrust.folder, devTrust.keys, devTrust.unwatched
	devTrust.folder, devTrust.keys, devTrust.read, devTrust.unwatched = devTrust.configured, []DevKey{key}, true, false
	devTrust.gen++
	devTrust.mu.Unlock()
	t.Cleanup(func() {
		devTrust.mu.Lock()
		devTrust.folder, devTrust.keys, devTrust.read, devTrust.unwatched = savedFolder, savedKeys, false, savedUnwatched
		devTrust.gen++
		devTrust.mu.Unlock()
	})
	var report []string
	defer func() {
		if candidate.Report != "" {
			if err := os.WriteFile(candidate.Report, []byte(strings.Join(report, "\n")+"\n"), 0o600); err != nil {
				t.Error(err)
			}
		}
	}()
	for _, file := range candidate.Files {
		code, proof, err := VerifyFile(filepath.Clean(file), nil)
		if err != nil {
			report = append(report, fmt.Sprintf("NO STANDING %s: %v", file, err))
			t.Error(report[len(report)-1])
			continue
		}
		publisher, listed := PublisherOfCode(code, proof)
		subject, _ := publisher.Subject()
		switch {
		case !listed:
			report = append(report, fmt.Sprintf("NO STANDING %s: signer %q, product %q, status %s", file, code.Subject, code.Product, code.Status))
			t.Error(report[len(report)-1])
		case publisher.Dev != key.Publisher:
			report = append(report, fmt.Sprintf("NO STANDING %s: stands as %s, not for %s", file, subject, key.Publisher))
			t.Error(report[len(report)-1])
		default:
			report = append(report, fmt.Sprintf("STANDING %s: %s", file, subject))
		}
	}
}
