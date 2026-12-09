package intelligence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	DebianURL     = "https://security-tracker.debian.org/tracker/data/json"
	UbuntuURL     = "https://security-metadata.canonical.com/oval/"
	MaxVendorJSON = 48 << 20
	maxDownload   = 128 << 20

	maxVendorAdvisories = 350000
)

var (
	ErrVendor = errors.New("invalid or incomplete vendor intelligence")
	ErrScope  = errors.New("unsupported intelligence distribution or release")
	cveID     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

type VendorSnapshot struct {
	SkippedDefinitions int        `json:"skipped_definitions,omitempty"`
	Advisories         []Advisory `json:"advisories"`
	SchemaVersion      int        `json:"schema_version"`
	Distribution       string     `json:"distribution"`
	Release            string     `json:"release"`
	Source             string     `json:"source"`
	SourceSHA256       string     `json:"source_sha256"`
	FetchedAt          time.Time  `json:"fetched_at"`
	SourceModified     time.Time  `json:"source_modified,omitempty"`
}

func VendorSource(distribution, release string) (string, error) {
	switch {
	case distribution == "debian" && releaseName.MatchString(release):
		return DebianURL, nil
	case distribution == "ubuntu" && releaseName.MatchString(release):
		return UbuntuURL + "com.ubuntu." + release + ".cve.oval.xml.bz2", nil
	default:
		return "", ErrScope
	}
}

func FetchVendor(ctx context.Context, distribution, release string) (VendorSnapshot, error) {
	client := &http.Client{
		Timeout:       3 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return fetchVendor(ctx, distribution, release, client)
}

func fetchVendor(ctx context.Context, distribution, release string, client *http.Client) (VendorSnapshot, error) {
	source, err := VendorSource(distribution, release)
	if err != nil {
		return VendorSnapshot{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return VendorSnapshot{}, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(req)
	if err != nil {
		return VendorSnapshot{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > maxDownload {
		return VendorSnapshot{}, ErrVendor
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxDownload+1))
	if err != nil {
		return VendorSnapshot{}, err
	}
	if len(raw) > maxDownload {
		return VendorSnapshot{}, ErrVendor
	}
	fetched := time.Now().UTC()
	modified, _ := http.ParseTime(response.Header.Get("Last-Modified"))
	if modified.After(fetched.Add(clockSkew)) {
		return VendorSnapshot{}, ErrFuture
	}
	var entries []Advisory
	var skipped int
	if distribution == "debian" {
		entries, err = normalizeDebian(bytes.NewReader(raw), release)
	} else {
		entries, skipped, err = normalizeUbuntu(ctx, raw, release)
	}
	if err != nil {
		return VendorSnapshot{}, err
	}
	slices.SortFunc(entries, compareAdvisory)
	snapshot := VendorSnapshot{Advisories: entries, SchemaVersion: Version, Distribution: distribution,
		Release: release, Source: source, SourceSHA256: Fingerprint(raw), FetchedAt: fetched,
		SourceModified: modified, SkippedDefinitions: skipped}
	return snapshot, snapshot.Validate()
}

func compareAdvisory(a, b Advisory) int {
	if a.BinaryPackage != b.BinaryPackage {
		return strings.Compare(a.BinaryPackage, b.BinaryPackage)
	}
	if a.SourcePackage != b.SourcePackage {
		return strings.Compare(a.SourcePackage, b.SourcePackage)
	}
	return strings.Compare(a.ID, b.ID)
}

func (s VendorSnapshot) Validate() error {
	source, err := VendorSource(s.Distribution, s.Release)
	if err != nil || s.Source != source || s.SchemaVersion != Version || s.FetchedAt.IsZero() ||
		!digest.MatchString(s.SourceSHA256) || s.SourceModified.After(s.FetchedAt.Add(clockSkew)) ||
		s.SkippedDefinitions < 0 || len(s.Advisories) == 0 || len(s.Advisories) > maxVendorAdvisories {
		return ErrVendor
	}
	for i, entry := range s.Advisories {
		pkg := entry.SourcePackage
		if s.Distribution == "ubuntu" && entry.SourcePackage == "" {
			pkg = entry.BinaryPackage
		}
		if !cveID.MatchString(entry.ID) || !sourceName.MatchString(pkg) || !validAdvisoryStatus(entry) ||
			severity(entry.Severity) != entry.Severity ||
			(s.Distribution == "debian" && entry.BinaryPackage != "") ||
			(s.Distribution == "ubuntu" && entry.SourcePackage != "") ||
			(i > 0 && compareAdvisory(s.Advisories[i-1], entry) >= 0) {
			return ErrVendor
		}
	}
	return nil
}

func severity(value string) string {
	switch value {
	case "critical", "high", "medium", "low":
		return value
	default:
		return "unknown"
	}
}

type debianEntry struct {
	Releases map[string]struct {
		Status  string `json:"status"`
		Fixed   string `json:"fixed_version"`
		Urgency string `json:"urgency"`
	} `json:"releases"`
}

func normalizeDebian(reader io.Reader, release string) ([]Advisory, error) {
	decoder := json.NewDecoder(reader)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrVendor
	}
	var entries []Advisory
	seenPackages := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seenPackages[name] {
			return nil, ErrVendor
		}
		seenPackages[name] = true
		if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
			return nil, ErrVendor
		}
		seenIDs := make(map[string]bool)
		for decoder.More() {
			token, err := decoder.Token()
			id, ok := token.(string)
			var entry debianEntry
			if err != nil || !ok || seenIDs[id] || decoder.Decode(&entry) != nil || entry.Releases == nil {
				return nil, ErrVendor
			}
			seenIDs[id] = true
			info, found := entry.Releases[release]
			if !found || !cveID.MatchString(id) || !sourceName.MatchString(name) {
				continue
			}
			advisory := Advisory{ID: id, SourcePackage: name, Severity: severity(strings.TrimSuffix(info.Urgency, "**")), Status: "unknown"}
			switch info.Status {
			case "open":
				advisory.Status = "affected"
			case "resolved":
				switch {
				case info.Fixed == "0":
					advisory.Status = "not_affected"
				case ValidVersion(info.Fixed):
					advisory.Status, advisory.FixedVersion = "fixed", info.Fixed
				}
			case "undetermined":
			default:
				return nil, ErrVendor
			}
			entries = append(entries, advisory)
			if len(entries) > maxVendorAdvisories {
				return nil, ErrVendor
			}
		}
		if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
			return nil, ErrVendor
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, ErrVendor
	}
	if _, err := decoder.Token(); err != io.EOF || len(entries) == 0 {
		return nil, ErrVendor
	}
	return entries, nil
}
