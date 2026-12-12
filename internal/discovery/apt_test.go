package discovery

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const aptFixture = "serverupdateops-apt-v2\namd64\nlibexample\ti386\t1:2.0~rc1-1\thi \nnewer\n" +
	"libexample:i386:\n" +
	"  Installed: 1:2.0~rc1-1\n" +
	"  Candidate: 1:2.0-1\n" +
	"  Version table:\n" +
	"     1:2.0-1 990 (phased 50%)\n" +
	"        990 https://user:SECRET-CANARY@example.invalid stable/main i386 Packages\n" +
	" *** 1:2.0~rc1-1 100\n" +
	"        100 /var/lib/dpkg/status\n"

const aptEvidenceFixture = "serverupdateops-release\nID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n" +
	"serverupdateops-indexes\n" +
	"https://user:SECRET-CANARY@example.invalid stable/main i386 Packages|Debian|Debian-Security|oldstable-security|bookworm-security|main|i386|yes|Tue, 08 Dec 2026 20:24:30 UTC|Tue, 15 Dec 2026 20:24:30 UTC\n" +
	"serverupdateops-readiness\nno_issues_reported|1234|2345|held|not_observed|\nserverupdateops-end\n"

var assessmentTime = time.Date(2026, time.December, 9, 12, 0, 0, 0, time.UTC)

func TestAPTCandidateEvidence(t *testing.T) {
	got, err := parseAPT("libexample:i386", aptFixture+aptEvidenceFixture, assessmentTime)
	if err != nil || got.DPKG == nil || !got.DPKG.Held || got.DPKG.Architecture != "i386" ||
		got.LookupArchitecture != "i386" || got.Candidate != "1:2.0-1" || got.Relation != "newer" ||
		got.CandidatePriority == nil || *got.CandidatePriority != 990 || !got.CandidateInCachedIndex {
		t.Fatalf("unexpected assessment: %+v (%v)", got, err)
	}

	if got.Support.Status != "lts" || got.SecurityScope != "vendor_security" || !got.SecurityUpdateCandidate ||
		len(got.CandidateSources) != 1 || got.CandidateSources[0].MetadataStatus != "fresh" ||
		got.CandidateSources[0].AgeSeconds == nil || got.Readiness.FrontendLock != "held" ||
		got.Readiness.ArchiveAvailableKiB == nil || *got.Readiness.ArchiveAvailableKiB != 1234 {
		t.Fatalf("unexpected security, metadata or readiness evidence: %+v", got)
	}

	const installedOnly = "serverupdateops-apt-v2\namd64\nexample\tall\t2.0-1\tii \nequal\n" +
		"example:\n  Installed: 2.0-1\n  Candidate: 2.0-1\n  Version table:\n" +
		" *** 2.0-1 100\n        100 /var/lib/dpkg/status\n"
	got, err = parseAPT("example", installedOnly+aptEvidenceFixture, assessmentTime)
	if err != nil || got.DPKG == nil || got.DPKG.Architecture != "all" || got.DPKG.Held ||
		got.CandidateInCachedIndex || got.Relation != "equal" {
		t.Fatalf("unexpected installed-only assessment: %+v (%v)", got, err)
	}

	const missing = "serverupdateops-apt-v2\namd64\n\nnot_comparable\n\n"
	got, err = parseAPT("example", missing+aptEvidenceFixture, assessmentTime)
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
		"serverupdateops-apt-v2\namd64\n",
	} {
		if _, err := parseAPT("libexample:i386", data+aptEvidenceFixture, assessmentTime); !errors.Is(err, ErrAPT) {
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
	f.Add(aptFixture + aptEvidenceFixture)
	f.Add("serverupdateops-apt-v2\namd64\n\nnot_comparable\n\n" + aptEvidenceFixture)
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > outputLimit {
			return
		}
		report, err := parseAPT("libexample:i386", data, assessmentTime)
		if err == nil && report.Candidate != "" &&
			(!debianVersion.MatchString(report.Candidate) || report.CandidatePriority == nil) {
			t.Fatal("unvalidated APT evidence escaped parser")
		}
	})
}

func TestReleaseSupportCutoffs(t *testing.T) {
	for _, tc := range []struct {
		os         releaseIdentity
		day, state string
	}{
		{releaseIdentity{"debian", "12", "bookworm"}, "2026-07-11", "standard"},
		{releaseIdentity{"debian", "12", "bookworm"}, "2026-07-12", "lts"},
		{releaseIdentity{"debian", "12", "bookworm"}, "2028-06-30", "lts"},
		{releaseIdentity{"debian", "12", "bookworm"}, "2028-07-01", "end_of_life"},
		{releaseIdentity{"debian", "11", "bullseye"}, "2026-09-01", "end_of_life"},
		{releaseIdentity{"ubuntu", "24.04", "noble"}, "2029-04-30", "standard"},
		{releaseIdentity{"ubuntu", "24.04", "noble"}, "2029-05-15", "support_transition"},
		{releaseIdentity{"ubuntu", "24.04", "noble"}, "2029-06-01", "extended_entitlement_required"},
		{releaseIdentity{"ubuntu", "99.04", "unknown"}, "2026-12-09", "unknown"},
		{releaseIdentity{"derivative", "12", "bookworm"}, "2026-12-09", "unsupported_distribution"},
	} {
		now, err := time.Parse(time.DateOnly, tc.day)
		if err != nil {
			t.Fatal(err)
		}
		if got := classifySupport(tc.os, now); got.Status != tc.state {
			t.Errorf("%+v on %s: got %s, want %s", tc.os, tc.day, got.Status, tc.state)
		}
	}
}

func TestReleaseMetadata(t *testing.T) {
	for _, tc := range []struct{ date, until, state string }{
		{"Tue, 08 Dec 2026 20:24:30 UTC", "", "fresh"},
		{"Tue, 01 Dec 2026 20:24:30 UTC", "", "stale"},
		{"Tue, 01 Dec 2026 20:24:30 UTC", "Tue, 08 Dec 2026 20:24:30 UTC", "expired"},
		{"Thu, 10 Dec 2026 00:00:00 +0000", "", "future"},
		{"", "", "unknown"},
		{"garbage", "", "unknown"},
		{"Tue, 08 Dec 2026 20:24:30 UTC", "garbage", "unknown"},
	} {
		var source APTSource
		source.readMetadata(tc.date, tc.until, assessmentTime)
		if source.MetadataStatus != tc.state {
			t.Errorf("date %q, until %q: got %s, want %s", tc.date, tc.until, source.MetadataStatus, tc.state)
		}
	}
}

func TestSecurityScopeDoesNotTrustLabelsAlone(t *testing.T) {
	for _, tc := range []struct{ evidence, scope string }{
		{strings.Replace(aptEvidenceFixture, "|yes|", "|no|", 1), "vendor_security"},
		{strings.Replace(aptEvidenceFixture, "bookworm-security", "trixie-security", 1), "other"},
		{strings.Replace(aptEvidenceFixture, "Debian|Debian-Security", "Other|Debian-Security", 1), "other"},
		{strings.Replace(aptEvidenceFixture, "08 Dec 2026", "01 Dec 2026", 1), "vendor_security"},
	} {
		result, err := parseAPT("libexample:i386", aptFixture+tc.evidence, assessmentTime)
		if err != nil || result.SecurityScope != tc.scope || result.SecurityUpdateCandidate {
			t.Errorf("unexpected security result: %+v (%v)", result, err)
		}
	}
}

func TestUbuntuESMSecurityPocket(t *testing.T) {
	os := releaseIdentity{id: "ubuntu", codename: "resolute"}
	for _, tc := range []struct {
		origin, label, suite, codename string
		security                       bool
	}{
		{"UbuntuESMApps", "UbuntuESMApps", "resolute-apps-security", "resolute", true},
		{"UbuntuESM", "UbuntuESM", "resolute-infra-security", "resolute", true},
		{"UbuntuESMApps", "UbuntuESMApps", "resolute-apps-updates", "resolute", false},
		{"UbuntuESMApps", "UbuntuESMApps", "noble-apps-security", "noble", false},
		{"UbuntuESMApps", "Other", "resolute-apps-security", "resolute", false},
		{"ThirdParty", "UbuntuESMApps", "resolute-apps-security", "resolute", false},
	} {
		source := APTSource{Origin: tc.origin, Label: tc.label, Suite: tc.suite, Codename: tc.codename}
		if got := securityPocket(source, os) == "vendor_security"; got != tc.security {
			t.Errorf("security pocket for %+v = %t; want %t", source, got, tc.security)
		}
	}
}
