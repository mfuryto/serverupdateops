package discovery

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const metadataMaxAge = 7 * 24 * time.Hour
const metadataClockTolerance = 10 * time.Minute

var releaseToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+ /-]{0,95}$`)

type APTSource struct {
	Origin         string     `json:"origin,omitempty"`
	Label          string     `json:"label,omitempty"`
	Suite          string     `json:"suite,omitempty"`
	Codename       string     `json:"codename,omitempty"`
	Component      string     `json:"component,omitempty"`
	Architecture   string     `json:"architecture,omitempty"`
	APTTrusted     *bool      `json:"apt_trusted,omitempty"`
	SecurityPocket string     `json:"security_pocket"`
	MetadataStatus string     `json:"metadata_status"`
	PublishedAt    *time.Time `json:"published_at,omitempty"`
	ValidUntil     *time.Time `json:"valid_until,omitempty"`
	AgeSeconds     *int64     `json:"age_seconds,omitempty"`
}

type APTReadiness struct {
	DPKGAudit           string  `json:"dpkg_audit"`
	ArchiveAvailableKiB *uint64 `json:"archive_available_kib,omitempty"`
	DPKGAvailableKiB    *uint64 `json:"dpkg_available_kib,omitempty"`
	FrontendLock        string  `json:"frontend_lock"`
	DPKGLock            string  `json:"dpkg_lock"`
	ListsLock           string  `json:"lists_lock"`
}

type aptEvidence struct {
	support   ReleaseSupport
	indexes   map[string]APTSource
	readiness APTReadiness
}

func parseAPTEvidence(payload string, now time.Time) (string, aptEvidence, error) {
	policy, remaining, ok := strings.Cut(payload, "\nserverupdateops-release\n")
	if !ok {
		return "", aptEvidence{}, ErrAPT
	}
	release, remaining, ok := strings.Cut(remaining, "serverupdateops-indexes\n")
	if !ok {
		return "", aptEvidence{}, ErrAPT
	}
	indexes, remaining, ok := strings.Cut(remaining, "serverupdateops-readiness\n")
	if !ok {
		return "", aptEvidence{}, ErrAPT
	}
	readiness, ok := strings.CutSuffix(remaining, "\nserverupdateops-end\n")
	if !ok {
		return "", aptEvidence{}, ErrAPT
	}
	os := parseReleaseIdentity(release)
	return policy, aptEvidence{
		support: classifySupport(os, now), indexes: parseIndexEvidence(indexes, os, now),
		readiness: parseReadiness(readiness),
	}, nil
}

func parseIndexEvidence(lines string, os releaseIdentity, now time.Time) map[string]APTSource {
	indexes := make(map[string]APTSource)
	for line := range strings.SplitSeq(lines, "\n") {
		fields := strings.Split(line, "|")
		if len(fields) != 10 || fields[0] == "" {
			continue
		}
		values := fields[1:7]
		valid := true
		for _, val := range values {
			if !releaseToken.MatchString(val) {
				valid = false
			}
		}
		if !valid || (fields[7] != "yes" && fields[7] != "no") {
			continue
		}
		trusted := fields[7] == "yes"
		source := APTSource{
			Origin: fields[1], Label: fields[2], Suite: fields[3], Codename: fields[4],
			Component: fields[5], Architecture: fields[6], APTTrusted: &trusted,
		}
		source.SecurityPocket = securityPocket(source, os)
		source.readMetadata(fields[8], fields[9], now)
		if previous, exists := indexes[fields[0]]; exists && !sameSource(previous, source) {
			source = APTSource{SecurityPocket: "unknown", MetadataStatus: "unknown"}
		}
		indexes[fields[0]] = source
	}
	return indexes
}

func sameSource(a, b APTSource) bool {
	return a.Origin == b.Origin && a.Label == b.Label && a.Suite == b.Suite && a.Codename == b.Codename &&
		a.Component == b.Component && a.Architecture == b.Architecture && a.APTTrusted != nil && b.APTTrusted != nil &&
		*a.APTTrusted == *b.APTTrusted && a.PublishedAt != nil && b.PublishedAt != nil &&
		a.PublishedAt.Equal(*b.PublishedAt) &&
		((a.ValidUntil == nil && b.ValidUntil == nil) ||
			(a.ValidUntil != nil && b.ValidUntil != nil && a.ValidUntil.Equal(*b.ValidUntil)))
}

func securityPocket(source APTSource, os releaseIdentity) string {
	if os.codename == "" {
		return "unknown"
	}
	pocket := os.codename + "-security"
	switch os.id {
	case "debian":
		if source.Origin == "Debian" && source.Label == "Debian-Security" && source.Codename == pocket {
			return "vendor_security"
		}
	case "ubuntu":
		if source.Codename != os.codename {
			return "other"
		}
		if source.Origin == source.Label &&
			(source.Origin == "Ubuntu" && source.Suite == pocket ||
				source.Origin == "UbuntuESMApps" && source.Suite == os.codename+"-apps-security" ||
				source.Origin == "UbuntuESM" && source.Suite == os.codename+"-infra-security") {
			return "vendor_security"
		}
	default:
		return "unknown"
	}
	return "other"
}

func (source *APTSource) readMetadata(rawDate, rawUntil string, now time.Time) {
	source.MetadataStatus = "unknown"
	if rawDate != "" {
		date, err := parseReleaseTime(rawDate)
		if err != nil {
			return
		}
		source.PublishedAt = &date
		age := int64(now.Sub(date) / time.Second)
		source.AgeSeconds = &age
	}
	if rawUntil != "" {
		until, err := parseReleaseTime(rawUntil)
		if err != nil || (source.PublishedAt != nil && until.Before(*source.PublishedAt)) {
			return
		}
		source.ValidUntil = &until
	}
	switch {
	case source.PublishedAt != nil && source.PublishedAt.After(now.Add(metadataClockTolerance)):
		source.MetadataStatus = "future"
	case source.ValidUntil != nil && !now.Before(*source.ValidUntil):
		source.MetadataStatus = "expired"
	case source.PublishedAt == nil:
	case now.Sub(*source.PublishedAt) > metadataMaxAge:
		source.MetadataStatus = "stale"
	default:
		source.MetadataStatus = "fresh"
	}
}

func parseReleaseTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if strings.HasSuffix(value, " UTC") || strings.HasSuffix(value, " GMT") {
		value = value[:len(value)-3] + "+0000"
	}
	stamp, err := time.Parse(time.RFC1123Z, value)
	return stamp.UTC(), err
}

func securityIndexes(indexes map[string]APTSource, arch string) []APTSource {
	sources := []APTSource{}
	for _, key := range slices.Sorted(maps.Keys(indexes)) {
		source := indexes[key]
		if source.SecurityPocket == "vendor_security" && (source.Architecture == arch || source.Architecture == "all") {
			sources = append(sources, source)
		}
	}
	return sources
}

func candidateSecurity(assessment APTAssessment) (string, bool) {
	if assessment.Candidate == "" {
		return "no_candidate", false
	}
	vendor, other, unknown, fresh := false, false, false, false
	for _, source := range assessment.CandidateSources {
		switch source.SecurityPocket {
		case "vendor_security":
			vendor = true
			fresh = fresh || (source.APTTrusted != nil && *source.APTTrusted && source.MetadataStatus == "fresh")
		case "other":
			other = true
		default:
			unknown = true
		}
	}
	switch {
	case vendor:
		return "vendor_security", fresh && assessment.Relation == "newer"
	case other && !unknown:
		return "other", false
	default:
		return "unknown", false
	}
}

func parseReadiness(line string) APTReadiness {
	status := APTReadiness{DPKGAudit: "unknown", FrontendLock: "unknown", DPKGLock: "unknown", ListsLock: "unknown"}
	fields := strings.Split(line, "|")
	if len(fields) != 6 {
		return status
	}
	switch fields[0] {
	case "issues_observed", "no_issues_reported":
		status.DPKGAudit = fields[0]
	}
	available := func(field string) *uint64 {
		if value, err := strconv.ParseUint(field, 10, 64); err == nil {
			return &value
		}
		return nil
	}
	status.ArchiveAvailableKiB = available(fields[1])
	status.DPKGAvailableKiB = available(fields[2])
	locks := []*string{&status.FrontendLock, &status.DPKGLock, &status.ListsLock}
	for i, lock := range locks {
		switch fields[i+3] {
		case "held", "not_observed":
			*lock = fields[i+3]
		}
	}
	return status
}
