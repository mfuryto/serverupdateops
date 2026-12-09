package discovery

import (
	"errors"
	"strings"
	"testing"
)

const aptFixture = "serverupdateops-apt-v1\namd64\nlibexample\ti386\t1:2.0~rc1-1\thi \nnewer\n" +
	"libexample:i386:\n" +
	"  Installed: 1:2.0~rc1-1\n" +
	"  Candidate: 1:2.0-1\n" +
	"  Version table:\n" +
	"     1:2.0-1 990 (phased 50%)\n" +
	"        990 https://user:SECRET-CANARY@example.invalid stable/main i386 Packages\n" +
	" *** 1:2.0~rc1-1 100\n" +
	"        100 /var/lib/dpkg/status\n"

func TestAPTCandidateEvidence(t *testing.T) {
	got, err := parseAPT("libexample:i386", aptFixture)
	if err != nil || got.DPKG == nil || !got.DPKG.Held || got.DPKG.Architecture != "i386" ||
		got.LookupArchitecture != "i386" || got.Candidate != "1:2.0-1" || got.Relation != "newer" ||
		got.CandidatePriority == nil || *got.CandidatePriority != 990 || !got.CandidateInCachedIndex {
		t.Fatalf("unexpected assessment: %+v (%v)", got, err)
	}

	const installedOnly = "serverupdateops-apt-v1\namd64\nexample\tall\t2.0-1\tii \nequal\n" +
		"example:\n  Installed: 2.0-1\n  Candidate: 2.0-1\n  Version table:\n" +
		" *** 2.0-1 100\n        100 /var/lib/dpkg/status\n"
	got, err = parseAPT("example", installedOnly)
	if err != nil || got.DPKG == nil || got.DPKG.Architecture != "all" || got.DPKG.Held ||
		got.CandidateInCachedIndex || got.Relation != "equal" {
		t.Fatalf("unexpected installed-only assessment: %+v (%v)", got, err)
	}

	const missing = "serverupdateops-apt-v1\namd64\n\nnot_comparable\n\n"
	got, err = parseAPT("example", missing)
	if err != nil || got.DPKG != nil || got.Candidate != "" || got.Relation != "not_comparable" {
		t.Fatalf("unexpected missing package assessment: %+v (%v)", got, err)
	}
}

func TestAPTRejectsUnvalidatedEvidence(t *testing.T) {
	for _, data := range []string{
		strings.Replace(aptFixture, "Candidate: 1:2.0-1", "Candidate: \x1b[31m", 1),
		strings.Replace(aptFixture, "Installed: 1:2.0~rc1-1", "Installed: 1:1.9-1", 1),
		strings.Replace(aptFixture, "     1:2.0-1 990", "     1:2.1-1 990", 1),
		strings.Replace(aptFixture, "libexample:i386:", "other:i386:", 1),
		strings.Replace(aptFixture, "newer", "not_comparable", 1),
		"serverupdateops-apt-v1\namd64\n",
	} {
		if _, err := parseAPT("libexample:i386", data); !errors.Is(err, ErrAPT) {
			t.Fatal("accepted malformed policy")
		}
	}
	for _, selector := range []string{"--option", "bash;id", "bash\napt", "bash:any", "bash:native", "bash:linux-any", "bash:amd64:all", "bash/unstable", "bash=1", "bash*"} {
		if !errors.Is(ValidatePackage(selector), ErrPackage) {
			t.Fatalf("accepted selector %q", selector)
		}
	}
	for _, selector := range []string{"bash", "libstdc++6:amd64", "linux-image-6.1.0-39-amd64"} {
		if err := ValidatePackage(selector); err != nil {
			t.Fatalf("rejected selector %q: %v", selector, err)
		}
	}
}

func FuzzAPT(f *testing.F) {
	f.Add(aptFixture)
	f.Add("serverupdateops-apt-v1\namd64\n\nnot_comparable\n\n")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > outputLimit {
			return
		}
		report, err := parseAPT("libexample:i386", data)
		if err == nil && report.Candidate != "" &&
			(!debianVersion.MatchString(report.Candidate) || report.CandidatePriority == nil) {
			t.Fatal("unvalidated APT evidence escaped parser")
		}
	})
}
