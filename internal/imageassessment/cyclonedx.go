// Package imageassessment normalizes local software and vulnerability evidence.
package imageassessment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxDocument   = 8 << 20
	maxDepth      = 64
	maxComponents = 50000
	maxFindings   = 50000
)

var (
	ErrDocument  = errors.New("invalid or oversized CycloneDX evidence")
	ErrVersion   = errors.New("unsupported CycloneDX JSON version")
	ErrDigest    = errors.New("image digest must be a lowercase sha256 OCI digest")
	ErrSubject   = errors.New("CycloneDX metadata does not describe a container image")
	ErrReference = errors.New("ambiguous or missing CycloneDX component reference")
	imageDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type Component struct {
	Ref     string `json:"bom_ref,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

type Finding struct {
	ID           string `json:"id,omitempty"`
	Source       string `json:"source,omitempty"`
	Severity     string `json:"reported_severity"`
	Analysis     string `json:"reported_analysis,omitempty"`
	ComponentRef string `json:"component_ref,omitempty"`
}

type Report struct {
	SchemaVersion         int         `json:"schema_version"`
	Format                string      `json:"format"`
	FormatVersion         string      `json:"format_version"`
	DocumentSHA256        string      `json:"document_sha256"`
	DeclaredImageDigest   string      `json:"operator_declared_image_digest,omitempty"`
	Subject               *Component  `json:"subject,omitempty"`
	ReportedAt            *time.Time  `json:"reported_at,omitempty"`
	DatabaseFreshness     string      `json:"database_freshness"`
	VulnerabilityEvidence string      `json:"vulnerability_evidence"`
	Components            []Component `json:"components"`
	Findings              []Finding   `json:"findings"`
}

type componentNode struct {
	Ref      string          `json:"bom-ref"`
	Type     string          `json:"type"`
	Name     string          `json:"name"`
	Version  string          `json:"version"`
	PURL     string          `json:"purl"`
	Children []componentNode `json:"components"`
}

type bom struct {
	Format   string `json:"bomFormat"`
	Version  string `json:"specVersion"`
	Metadata struct {
		Component *componentNode `json:"component"`
		Timestamp *time.Time     `json:"timestamp"`
	} `json:"metadata"`
	Components      []componentNode `json:"components"`
	Vulnerabilities json.RawMessage `json:"vulnerabilities"`
}

type vulnerability struct {
	ID     string `json:"id"`
	Source struct {
		Name string `json:"name"`
	} `json:"source"`
	Ratings []struct {
		Severity string `json:"severity"`
	} `json:"ratings"`
	Analysis struct {
		State string `json:"state"`
	} `json:"analysis"`
	Affects []struct {
		Ref string `json:"ref"`
	} `json:"affects"`
}

// ReadCycloneDX produces an observation from untrusted local evidence.
// A supplied digest is an operator declaration, independent of the BOM hash.
func ReadCycloneDX(input io.Reader, declaredDigest string) (Report, error) {
	if declaredDigest != "" && !imageDigest.MatchString(declaredDigest) {
		return Report{}, ErrDigest
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxDocument+1))
	if err != nil {
		return Report{}, err
	}
	if len(raw) > maxDocument || !safeJSON(raw) {
		return Report{}, ErrDocument
	}
	var document bom
	if json.Unmarshal(raw, &document) != nil {
		return Report{}, ErrDocument
	}
	if document.Format != "CycloneDX" {
		return Report{}, ErrDocument
	}
	switch document.Version {
	case "1.4", "1.5", "1.6", "1.7":
	default:
		return Report{}, ErrVersion
	}
	if declaredDigest != "" && (document.Metadata.Component == nil || document.Metadata.Component.Type != "container") {
		return Report{}, ErrSubject
	}
	sum := sha256.Sum256(raw)
	report := Report{
		SchemaVersion: 1, Format: "CycloneDX", FormatVersion: document.Version,
		DocumentSHA256: hex.EncodeToString(sum[:]), DeclaredImageDigest: declaredDigest,
		ReportedAt: document.Metadata.Timestamp, DatabaseFreshness: "unknown",
		Components: []Component{}, Findings: []Finding{},
	}
	refs := make(map[string]bool)
	if subject := document.Metadata.Component; subject != nil {
		component, err := subject.component(refs)
		if err != nil {
			return Report{}, err
		}
		report.Subject = &component
		if err := appendComponents(&report, subject.Children, refs); err != nil {
			return Report{}, err
		}
	}
	if err := appendComponents(&report, document.Components, refs); err != nil {
		return Report{}, err
	}
	if err := appendFindings(&report, document.Vulnerabilities, refs); err != nil {
		return Report{}, err
	}
	return report, nil
}

func (node componentNode) component(refs map[string]bool) (Component, error) {
	if !safeText(node.Ref, 1024) || !safeText(node.Name, 512) || strings.TrimSpace(node.Name) == "" ||
		!safeText(node.Type, 64) || node.Type == "" || !safeText(node.Version, 512) || !safeText(node.PURL, 2048) {
		return Component{}, ErrDocument
	}
	if node.Ref != "" {
		if refs[node.Ref] {
			return Component{}, ErrReference
		}
		refs[node.Ref] = true
	}
	return Component{node.Ref, node.Type, node.Name, node.Version, node.PURL}, nil
}

func appendComponents(report *Report, nodes []componentNode, refs map[string]bool) error {
	for _, node := range nodes {
		if len(report.Components) >= maxComponents {
			return ErrDocument
		}
		component, err := node.component(refs)
		if err != nil {
			return err
		}
		report.Components = append(report.Components, component)
		if err := appendComponents(report, node.Children, refs); err != nil {
			return err
		}
	}
	return nil
}

func appendFindings(report *Report, raw json.RawMessage, refs map[string]bool) error {
	report.VulnerabilityEvidence = "not_provided"
	if len(raw) == 0 {
		return nil
	}
	var findings []vulnerability
	if json.Unmarshal(raw, &findings) != nil || findings == nil || len(findings) > maxFindings {
		return ErrDocument
	}
	report.VulnerabilityEvidence = "none_reported"
	if len(findings) != 0 {
		report.VulnerabilityEvidence = "findings_reported"
	}
	for _, entry := range findings {
		if !safeText(entry.ID, 256) || !safeText(entry.Source.Name, 256) || !safeText(entry.Analysis.State, 64) ||
			(strings.TrimSpace(entry.ID) == "" && len(entry.Affects) == 0) {
			return ErrDocument
		}
		finding := Finding{ID: entry.ID, Source: entry.Source.Name, Severity: "unknown", Analysis: entry.Analysis.State}
		// CycloneDX can carry multiple ratings. Preserve the highest stated severity.
		severities := []string{"unknown", "info", "low", "medium", "high", "critical"}
		for _, rating := range entry.Ratings {
			if slices.Index(severities, strings.ToLower(rating.Severity)) > slices.Index(severities, finding.Severity) {
				finding.Severity = strings.ToLower(rating.Severity)
			}
		}
		if len(entry.Affects) == 0 {
			report.Findings = append(report.Findings, finding)
		}
		if len(report.Findings)+len(entry.Affects) > maxFindings {
			return ErrDocument
		}
		seen := make(map[string]bool)
		for _, affected := range entry.Affects {
			if !refs[affected.Ref] || seen[affected.Ref] {
				return ErrReference
			}
			seen[affected.Ref] = true
			finding.ComponentRef = affected.Ref
			report.Findings = append(report.Findings, finding)
		}
	}
	return nil
}

func safeText(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return false
		}
	}
	return true
}

// Validate structural limits, duplicate keys (including alternate casing,
// which Go's struct decoder treats as aliases), and trailing data.
func safeJSON(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !readJSONValue(decoder, 0) {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func readJSONValue(decoder *json.Decoder, depth int) bool {
	if depth > maxDepth {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, container := token.(json.Delim)
	if !container {
		return true
	}
	var end json.Delim
	switch delimiter {
	case '{':
		end = '}'
		keys := make(map[string]bool)
		for decoder.More() {
			token, err := decoder.Token()
			key, ok := token.(string)
			key = strings.ToLower(key)
			if err != nil || !ok || keys[key] || !readJSONValue(decoder, depth+1) {
				return false
			}
			keys[key] = true
		}
	case '[':
		end = ']'
		for decoder.More() {
			if !readJSONValue(decoder, depth+1) {
				return false
			}
		}
	default:
		return false
	}
	token, err = decoder.Token()
	return err == nil && token == end
}
