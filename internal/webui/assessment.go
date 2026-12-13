package webui

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

const maxDisplayedFindings = 500

type finding struct {
	Advisory            string `json:"advisory"`
	Package             string `json:"package"`
	Installed           string `json:"installed"`
	Fixed               string `json:"fixed,omitempty"`
	ESM                 bool   `json:"ubuntu_esm,omitempty"`
	Candidate           string `json:"apt_candidate,omitempty"`
	CandidateReachesFix bool   `json:"candidate_reaches_fix,omitempty"`
	Basis               string `json:"version_basis"`
	Priority            string `json:"priority"`
	Result              string `json:"result"`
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
	CandidatesObserved bool                     `json:"apt_candidates_observed,omitempty"`
}

type assessmentReport struct {
	HostID             string                       `json:"host_id"`
	Packages           *packageReport               `json:"packages,omitempty"`
	PackageError       string                       `json:"package_error,omitempty"`
	Configuration      *app.ConfigurationAssessment `json:"configuration,omitempty"`
	ConfigurationError string                       `json:"configuration_error,omitempty"`
	Python             *discovery.PythonInventory   `json:"python,omitempty"`
	PythonError        string                       `json:"python_error,omitempty"`
	Summary            *fleetEvidence               `json:"summary,omitempty"`
	SummaryError       string                       `json:"summary_error,omitempty"`
}

func (d *dashboard) assessment(ctx context.Context, id string) assessmentReport {
	report := assessmentReport{HostID: id}
	host, hostErr := d.app.Host(id)
	evidence := fleetEvidence{HostID: id}
	packages, err := d.app.AssessIntelligence(ctx, id, "", d.transport)
	if err != nil {
		report.PackageError = assessmentError(err)
	} else {
		report.Packages = summarizePackages(packages)
		evidence.Distribution, evidence.Version = packages.Release.Distribution, packages.Release.Version
		evidence.Advisories = report.Packages.FeedFetchedAt
		evidence.Coverage = packages.Coverage
		if packages.Coverage == "package_matches_only" && packages.Freshness == "fresh" {
			evidence.Findings = &report.Packages.Affected
			if report.Packages.NeedsReview != 0 || report.Packages.SkippedDefinitions != 0 {
				evidence.Coverage = "partial"
			}
		} else if packages.Coverage == "package_matches_only" {
			evidence.Coverage = packages.Freshness
		}
	}
	if lookup, ok := d.transport.(aptUpdateReader); ok && hostErr == nil {
		aptCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		updates, err := lookup.ListAPTUpdates(aptCtx, host.Destination, host.Bastion)
		stop()
		if err == nil && updates.IndexCount != nil && *updates.IndexCount > 0 {
			count := len(updates.Updates)
			evidence.PackageCount, evidence.Metadata = &count, updates.NewestIndex
			if report.Packages != nil {
				attachCachedCandidates(report.Packages, updates.Updates)
				if evidence.Findings != nil {
					fixes := 0
					for _, item := range report.Packages.Findings {
						if item.Result == "affected" && item.CandidateReachesFix {
							fixes++
						}
					}
					evidence.Fixes = &fixes
				}
			}
		}
	}
	configuration, err := d.app.AssessConfiguration(ctx, id, app.LinuxBaselineProfile, d.transport)
	if err != nil {
		report.ConfigurationError = assessmentError(err)
	} else {
		report.Configuration = &configuration
	}
	if inspector, ok := d.transport.(interface {
		InspectPythonPackages(context.Context, string, string) (discovery.PythonInventory, error)
	}); ok {
		if hostErr == nil {
			pctx, stop := context.WithTimeout(ctx, 8*time.Second)
			defer stop()
			result, err := inspector.InspectPythonPackages(pctx, host.Destination, host.Bastion)
			if err == nil {
				report.Python = &result
			} else {
				report.PythonError = "Python metadata could not be read. Check that Python 3 is available to the SSH account."
			}
		}
	}
	if inspector, ok := d.transport.(app.Discoverer); ok && hostErr == nil {
		factsCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		facts, err := inspector.Discover(factsCtx, host.Destination, host.Bastion)
		stop()
		if err == nil {
			evidence.Architecture, evidence.Reboot = facts.Architecture, &facts.RebootRequiredMarker
			if evidence.Distribution == "" {
				evidence.Distribution, evidence.Version = facts.OSID, facts.OSVersion
			}
		}
	}
	if hostErr == nil {
		now := time.Now().UTC()
		evidence.Checked = &now
		report.Summary = &evidence
		if err := d.updateFleet(host, func(saved *fleetEvidence) {
			evidence.Images, evidence.ImagesAt, evidence.ImagesPartial = saved.Images, saved.ImagesAt, saved.ImagesPartial
			*saved = evidence
		}); err != nil {
			report.SummaryError = "The latest evidence could not be saved to Fleet overview."
		}
	}
	return report
}

func attachCachedCandidates(report *packageReport, updates []discovery.APTUpdate) {
	report.CandidatesObserved = true
	versions := make(map[string]string, len(updates))
	for _, item := range updates {
		versions[item.Package+":"+item.Architecture] = item.Candidate
	}
	for i := range report.Findings {
		item := &report.Findings[i]
		item.Candidate = versions[item.Package]
		if item.Basis == "binary" && item.Fixed != "" && item.Candidate != "" {
			item.CandidateReachesFix = intelligence.CompareVersions(item.Candidate, item.Fixed) >= 0
		}
	}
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
			ESM: app.IsUbuntuESMFix(report.Release.Distribution, match.Advisory.FixedVersion),
		})
	}
	for _, bucket := range buckets {
		summary.Findings = append(summary.Findings, bucket[:min(len(bucket), maxDisplayedFindings-len(summary.Findings))]...)
	}
	return summary
}

var priorityOrder = [...]string{"critical", "high", "medium", "low", "review"}
