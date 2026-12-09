package discovery

import (
	"errors"
	"strings"
	"testing"
)

func TestParseAPTUpdates(t *testing.T) {
	rows, err := parseAPTUpdates("Listing...\nexample/stable-security,stable 2:1.0-1 amd64 [upgradable from: 1.9-1]\n" +
		"example-data/stable 2.0-1 all [upgradable from: 1.0-1]\n")
	if err != nil || len(rows) != 2 || rows[0].Candidate != "2:1.0-1" || rows[1].Architecture != "all" {
		t.Fatalf("unexpected updates: %+v (%v)", rows, err)
	}
	if rows, err := parseAPTUpdates("Listing...\n"); err != nil || rows == nil || len(rows) != 0 {
		t.Fatalf("unexpected empty result: %+v (%v)", rows, err)
	}
	if _, err := parseAPTUpdates("Listing...\nexample/stable 1.0 amd64 [upgradable from: 2.0]\n"); !errors.Is(err, ErrAPTUpdates) {
		t.Fatalf("accepted non-upgrade: %v", err)
	}
}

func TestParseAPTCandidateChecksSourceAndArchive(t *testing.T) {
	row := "Package: example-bin\nVersion: 2.0-1+b2\nArchitecture: amd64\nSource: example (2.0-1)\nSHA256: " + strings.Repeat("a", 64)
	got, err := parseAPTCandidate(row+"\n\n"+row+"\n", "example-bin", "2.0-1+b2", "amd64")
	if err != nil || got.Source != "example" || got.SourceVersion != "2.0-1" {
		t.Fatalf("unexpected archive record: %+v (%v)", got, err)
	}
	conflict := strings.Replace(row, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)
	if _, err := parseAPTCandidate(row+"\n\n"+conflict, "example-bin", "2.0-1+b2", "amd64"); !errors.Is(err, ErrAPTCandidate) {
		t.Fatalf("accepted ambiguous archives: %v", err)
	}
}

func TestAPTUpdateSnapshotExplainsEmptyIndexes(t *testing.T) {
	snapshot, err := parseAPTUpdatesSnapshot("serverupdateops-apt-updates-v1\nfixture-host\n0|\nListing...\n")
	if err != nil || snapshot.RemoteHostname != "fixture-host" || snapshot.IndexCount == nil ||
		*snapshot.IndexCount != 0 || snapshot.NewestIndex != nil || len(snapshot.Updates) != 0 {
		t.Fatalf("empty index evidence: %+v (%v)", snapshot, err)
	}
	snapshot, err = parseAPTUpdatesSnapshot("serverupdateops-apt-updates-v1\nfixture-host\n3|1760000000\nListing...\n")
	if err != nil || snapshot.IndexCount == nil || *snapshot.IndexCount != 3 || snapshot.NewestIndex == nil ||
		snapshot.NewestIndex.Unix() != 1760000000 {
		t.Fatalf("cached index evidence: %+v (%v)", snapshot, err)
	}
}
