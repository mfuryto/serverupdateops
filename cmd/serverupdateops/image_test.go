package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/imageassessment"
)

func TestImageAssessmentCLI(t *testing.T) {
	const evidence = `{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"component":{"type":"container","name":"fixture"}},"vulnerabilities":[]}`
	digest := "sha256:" + strings.Repeat("b", 64)
	var output, diagnostics bytes.Buffer
	code := run(context.Background(), []string{"image", "assess", digest, "-"}, strings.NewReader(evidence), &output, &diagnostics)
	var result imageassessment.Report
	if code != 0 || json.Unmarshal(output.Bytes(), &result) != nil || result.DeclaredImageDigest != digest ||
		result.VulnerabilityEvidence != "none_reported" || diagnostics.Len() != 0 {
		t.Fatalf("image assess returned %d, stdout %s, stderr %s", code, &output, &diagnostics)
	}
	root := t.TempDir()
	target := filepath.Join(root, "report.json")
	if err := os.WriteFile(target, []byte(evidence), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "redirect.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code = run(context.Background(), []string{"sbom", "inspect", link}, strings.NewReader(""), &output, &diagnostics)
	if code != 1 || output.Len() != 0 || !strings.Contains(diagnostics.String(), "could not open CycloneDX input") {
		t.Fatalf("unsafe path returned %d, stdout %s, stderr %s", code, &output, &diagnostics)
	}
}

func TestScanCLIRejectsMutableImageReference(t *testing.T) {
	var output, diagnostics bytes.Buffer
	code := run(t.Context(), []string{"image", "scan", "--db-dir", t.TempDir(), "fixture:latest", t.TempDir()},
		strings.NewReader(""), &output, &diagnostics)
	if code != 1 || output.Len() != 0 || !strings.Contains(diagnostics.String(), imageassessment.ErrDigest.Error()) {
		t.Fatalf("mutable image scan returned %d, stdout %s, stderr %s", code, &output, &diagnostics)
	}
}
