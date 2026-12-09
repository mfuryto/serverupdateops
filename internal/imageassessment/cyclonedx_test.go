package imageassessment

import (
	"errors"
	"strings"
	"testing"
)

const imageFixture = `{
 "bomFormat":"CycloneDX",
 "specVersion":"1.6",
 "metadata":{"timestamp":"2026-12-09T10:00:00Z","component":{"bom-ref":"image","type":"container","name":"fixture-image"}},
 "components":[
   {"bom-ref":"os","type":"operating-system","name":"Fixture OS","components":[
      {"bom-ref":"pkg-1","type":"library","name":"fixture-lib","version":"1.0","purl":"pkg:deb/debian/fixture-lib@1.0"}
   ]}
 ],
 "vulnerabilities":[{"id":"FIXTURE-1","source":{"name":"synthetic"},"ratings":[{"severity":"low"},{"severity":"high"}],
   "analysis":{"state":"in_triage"},"affects":[{"ref":"pkg-1"}]}]
}`

func TestReadCycloneDX(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	report, err := ReadCycloneDX(strings.NewReader(imageFixture), digest)
	if err != nil || report.Subject == nil || report.Subject.Name != "fixture-image" ||
		report.DeclaredImageDigest != digest || len(report.DocumentSHA256) != 64 ||
		report.ReportedAt == nil || report.DatabaseFreshness != "unknown" ||
		report.VulnerabilityEvidence != "findings_reported" || len(report.Components) != 2 ||
		len(report.Findings) != 1 || report.Findings[0] != (Finding{"FIXTURE-1", "synthetic", "high", "in_triage", "pkg-1"}) {
		t.Fatalf("unexpected evidence: %+v (%v)", report, err)
	}
	mutated, err := ReadCycloneDX(strings.NewReader(imageFixture+"\n"), digest)
	if err != nil || mutated.DocumentSHA256 == report.DocumentSHA256 {
		t.Fatalf("document fingerprint did not cover exact bytes: %v", err)
	}
}

func TestCycloneDXCoverageAndValidation(t *testing.T) {
	const sbom = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`
	for _, tc := range []struct{ input, expected string }{
		{sbom, "not_provided"},
		{strings.TrimSuffix(sbom, "}") + `,"vulnerabilities":[]}`, "none_reported"},
	} {
		report, err := ReadCycloneDX(strings.NewReader(tc.input), "")
		if err != nil || report.VulnerabilityEvidence != tc.expected || len(report.Findings) != 0 {
			t.Fatalf("unexpected vulnerability coverage: %+v (%v)", report, err)
		}
	}
	for _, tc := range []struct {
		name   string
		raw    string
		digest string
		want   error
	}{
		{"no image subject", sbom, "sha256:" + strings.Repeat("0", 64), ErrSubject},
		{"bad digest", sbom, "mutable:latest", ErrDigest},
		{"schema mismatch", strings.Replace(sbom, "1.5", "9.0", 1), "", ErrVersion},
		{"dangling ref", strings.Replace(imageFixture, `"ref":"pkg-1"`, `"ref":"missing"`, 1), "", ErrReference},
		{"duplicate component", strings.Replace(imageFixture, `"bom-ref":"os"`, `"bom-ref":"pkg-1"`, 1), "", ErrReference},
		{"duplicate key", strings.Replace(sbom, `"components":[]`, `"components":[],"Components":[]`, 1), "", ErrDocument},
		{"terminal escape", strings.Replace(imageFixture, "fixture-lib", `fixture\u001b-lib`, 1), "", ErrDocument},
		{"trailing data", sbom + "{}", "", ErrDocument},
		{"null vulnerabilities", strings.TrimSuffix(sbom, "}") + `,"vulnerabilities":null}`, "", ErrDocument},
		{"depth limit", strings.Repeat("[", maxDepth+2) + "0" + strings.Repeat("]", maxDepth+2), "", ErrDocument},
		{"size limit", sbom + strings.Repeat(" ", maxDocument), "", ErrDocument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ReadCycloneDX(strings.NewReader(tc.raw), tc.digest); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}
}
