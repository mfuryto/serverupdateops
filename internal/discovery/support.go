package discovery

import (
	"strings"
	"time"
)

const supportDataReviewed = "2026-12-09"

type releaseIdentity struct {
	id, version, codename string
}

type ReleaseSupport struct {
	Distribution    string `json:"distribution,omitempty"`
	Version         string `json:"version,omitempty"`
	Codename        string `json:"codename,omitempty"`
	Status          string `json:"status"`
	StandardEnds    string `json:"standard_support_ends,omitempty"`
	LTSEnds         string `json:"lts_ends,omitempty"`
	ExtendedThrough string `json:"extended_support_through,omitempty"`
	Source          string `json:"source,omitempty"`
	ReviewedOn      string `json:"reviewed_on"`
}

type lifecycle struct {
	codename, standardEnds, ltsEnds, extendedThrough string
}

// Debian dates are the last covered UTC day. Canonical quotes months, so
// its cutoffs use month precision and a transition state during that month.
var debianLifecycle = map[string]lifecycle{
	"11": {"bullseye", "2024-08-14", "2026-08-31", ""},
	"12": {"bookworm", "2026-07-11", "2028-06-30", ""},
	"13": {"trixie", "2028-08-08", "2030-06-30", ""},
}

var ubuntuLifecycle = map[string]lifecycle{
	"18.04": {"bionic", "2023-05", "", "2028-05"},
	"20.04": {"focal", "2025-05", "", "2030-05"},
	"22.04": {"jammy", "2027-05", "", "2032-05"},
	"24.04": {"noble", "2029-05", "", "2034-05"},
	"26.04": {"resolute", "2031-05", "", "2036-05"},
	"26.10": {"stonking", "2027-07", "", ""},
}

func parseReleaseIdentity(payload string) releaseIdentity {
	values := make(map[string]string, 3)
	for line := range strings.SplitSeq(payload, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || (key != "ID" && key != "VERSION_ID" && key != "VERSION_CODENAME") {
			continue
		}
		if _, exists := values[key]; exists {
			return releaseIdentity{}
		}
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		if !factToken.MatchString(value) {
			return releaseIdentity{}
		}
		values[key] = value
	}
	return releaseIdentity{id: values["ID"], version: values["VERSION_ID"], codename: values["VERSION_CODENAME"]}
}

func classifySupport(os releaseIdentity, now time.Time) ReleaseSupport {
	result := ReleaseSupport{
		Distribution: os.id, Version: os.version, Codename: os.codename,
		Status: "unknown", ReviewedOn: supportDataReviewed,
	}
	var entry lifecycle
	switch os.id {
	case "debian":
		entry = debianLifecycle[os.version]
		result.Source = "https://www.debian.org/releases/"
	case "ubuntu":
		entry = ubuntuLifecycle[os.version]
		result.Source = "https://ubuntu.com/security/esm"
	case "":
		return result
	default:
		result.Status = "unsupported_distribution"
		return result
	}
	if entry.codename == "" || entry.codename != os.codename {
		return result
	}
	result.StandardEnds, result.LTSEnds, result.ExtendedThrough = entry.standardEnds, entry.ltsEnds, entry.extendedThrough
	day, month := now.UTC().Format(time.DateOnly), now.UTC().Format("2006-01")
	switch os.id {
	case "debian":
		switch {
		case day <= entry.standardEnds:
			result.Status = "standard"
		case day <= entry.ltsEnds:
			result.Status = "lts"
		default:
			result.Status = "end_of_life"
		}
	case "ubuntu":
		switch {
		case month < entry.standardEnds:
			result.Status = "standard"
		case month == entry.standardEnds || month == entry.extendedThrough:
			result.Status = "support_transition"
		case entry.extendedThrough != "" && month < entry.extendedThrough:
			result.Status = "extended_entitlement_required"
		default:
			result.Status = "end_of_life"
		}
	}
	return result
}
