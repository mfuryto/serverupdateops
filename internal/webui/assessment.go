package webui

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

const maxDisplayedFindings = 500

type finding struct {
	Advisory  string `json:"advisory"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Basis     string `json:"version_basis"`
	Priority  string `json:"priority"`
	Result    string `json:"result"`
}

type packageReport struct {
	Release            discovery.ReleaseSupport `json:"release"`
	ObservedAt         time.Time                `json:"observed_at"`
	Coverage           string                   `json:"coverage"`
	Freshness          string                   `json:"freshness,omitempty"`
	FeedFetchedAt      *time.Time               `json:"feed_fetched_at,omitempty"`
	SkippedDefinitions int                      `json:"skipped_definitions,omitempty"`
	Packages           int                      `json:"installed_packages"`
	Matched            int                      `json:"matched_packages"`
	Affected           int                      `json:"affected"`
	NeedsReview        int                      `json:"needs_review"`
	Findings           []finding                `json:"findings"`
}

type assessmentReport struct {
	HostID             string                       `json:"host_id"`
	Packages           *packageReport               `json:"packages,omitempty"`
	PackageError       string                       `json:"package_error,omitempty"`
	Configuration      *app.ConfigurationAssessment `json:"configuration,omitempty"`
	ConfigurationError string                       `json:"configuration_error,omitempty"`
}

func (d *dashboard) assessment(ctx context.Context, id string) assessmentReport {
	report := assessmentReport{HostID: id}
	packages, err := d.app.AssessIntelligence(ctx, id, "", d.transport)
	if err != nil {
		report.PackageError = assessmentError(err)
	} else {
		report.Packages = summarizePackages(packages)
	}
	configuration, err := d.app.AssessConfiguration(ctx, id, app.LinuxBaselineProfile, d.transport)
	if err != nil {
		report.ConfigurationError = assessmentError(err)
	} else {
		report.Configuration = &configuration
	}
	return report
}

func assessmentError(err error) string {
	switch {
	case errors.Is(err, discovery.ErrKeyChanged):
		return "The SSH host key changed. Verify it independently and review the known_hosts entry before retrying."
	case errors.Is(err, discovery.ErrKeyUnverified):
		return "The SSH host key is unverified. Confirm it through a trusted channel and enroll it in OpenSSH known_hosts."
	case errors.Is(err, discovery.ErrAuth):
		return "SSH authentication failed. Check the SSH username and authentication method in Edit server. For password login, update Server passwords and retry."
	case errors.Is(err, discovery.ErrUnreachable):
		return "SSH could not reach the destination. Check the address, SSH port and bastion route."
	case errors.Is(err, discovery.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "The assessment timed out."
	default:
		return "Assessment evidence is unavailable. Check the registered route and local data."
	}
}

func summarizePackages(report app.IntelligenceAssessment) *packageReport {
	summary := &packageReport{
		Release: report.Release, ObservedAt: report.ObservedAt, Coverage: report.Coverage,
		Freshness: report.Freshness, Packages: report.InstalledPackages, Matched: report.MatchedPackages,
		Findings: []finding{},
	}
	if report.Vendor != nil {
		summary.FeedFetchedAt = &report.Vendor.FetchedAt
		summary.SkippedDefinitions = report.Vendor.SkippedDefinitions
	}

	// Findings arrive sorted by package and advisory ID. Take a bounded
	// prefix from each priority to retain that ordering within ties.
	buckets := make([][]finding, len(priorityOrder))
	for _, match := range report.Findings {
		switch match.Result {
		case "affected":
			summary.Affected++
		case "unknown":
			summary.NeedsReview++
		default:
			continue
		}
		priority := match.Advisory.Severity
		index := slices.Index(priorityOrder[:], priority)
		if index < 0 || match.Result == "unknown" {
			index = len(priorityOrder) - 1
		}
		if len(buckets[index]) >= maxDisplayedFindings {
			continue
		}
		installed, basis := match.Package.SourceVersion, "source"
		if match.Advisory.BinaryPackage != "" {
			installed, basis = match.Package.BinaryVersion, "binary"
		}
		buckets[index] = append(buckets[index], finding{
			Advisory: match.Advisory.ID, Package: match.Package.Binary + ":" + match.Package.Architecture,
			Installed: installed, Basis: basis, Fixed: match.Advisory.FixedVersion, Priority: priorityOrder[index], Result: match.Result,
		})
	}
	for _, bucket := range buckets {
		summary.Findings = append(summary.Findings, bucket[:min(len(bucket), maxDisplayedFindings-len(summary.Findings))]...)
	}
	return summary
}

var priorityOrder = [...]string{"critical", "high", "medium", "low", "review"}
