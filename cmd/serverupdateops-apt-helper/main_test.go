package main

import (
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

func TestAPTGuardRejectsExtraOrChangedActions(t *testing.T) {
	change := rolloutwire.Change{
		Package: "fixture", Architecture: "amd64", Installed: "1.0", Candidate: "2.0",
		Artifact: strings.Repeat("a", 64), Service: "fixture.service",
	}
	const header = "VERSION 3\nAPT::Architecture=amd64\n\n"
	const row = "fixture 1.0 amd64 none < 2.0 amd64 none "
	valid := header + row + artifactPath(change) + "\n" + row + "**CONFIGURE**\n"
	if err := validateActions(strings.NewReader(valid), change); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		valid + row + "**REMOVE**\n",
		strings.Replace(valid, "fixture 1.0", "dependency 1.0", 1),
		strings.Replace(valid, "amd64", "i386", 2),
		strings.Replace(valid, "2.0", "3.0", 1),
		strings.Replace(valid, artifactPath(change), "/tmp/other.deb", 1),
		header + row + artifactPath(change) + "\n",
		"VERSION 2\n\n" + row + artifactPath(change) + "\n",
	} {
		if err := validateActions(strings.NewReader(invalid), change); err == nil {
			t.Fatalf("accepted unapproved action: %s", invalid)
		}
	}
}
