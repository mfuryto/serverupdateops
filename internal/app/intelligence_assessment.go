package app

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const maxAssessmentFindings = 500000

var ErrIntelligenceFindings = errors.New("package intelligence findings exceed the assessment limit")

type PackageObserver interface {
	InstalledPackages(context.Context, string, string) (discovery.PackageInventory, error)
}

type PackageFinding struct {
	Package  discovery.InstalledPackage `json:"package"`
	Advisory intelligence.Advisory      `json:"advisory"`
	Result   string                     `json:"result"`
}

type IntelligenceAssessment struct {
	SchemaVersion     int                       `json:"schema_version"`
	HostID            string                    `json:"host_id"`
	Release           discovery.ReleaseSupport  `json:"release"`
	ObservedAt        time.Time                 `json:"observed_at"`
	InstalledPackages int                       `json:"installed_packages"`
	MatchedPackages   int                       `json:"matched_packages"`
	Coverage          string                    `json:"coverage"`
	Freshness         string                    `json:"freshness,omitempty"`
	Vendor            *VendorIntelligenceStatus `json:"vendor,omitempty"`
	Bundle            *IntelligenceStatus       `json:"signed_bundle,omitempty"`
	Findings          []PackageFinding          `json:"findings"`
}

// AssessIntelligence reads installed package evidence over SSH and matches it
// locally. An explicit feed selects an operator-signed snapshot.
func (a App) AssessIntelligence(ctx context.Context, hostID, feed string, observer PackageObserver) (IntelligenceAssessment, error) {
	if feed != "" && !target.ValidLabel(feed) {
		return IntelligenceAssessment{}, intelligence.ErrInvalid
	}
	host, err := a.Host(hostID)
	if err != nil {
		return IntelligenceAssessment{}, err
	}
	return a.assessIntelligenceForHost(ctx, host, feed, observer)
}

func (a App) assessIntelligenceForHost(ctx context.Context, host Host, feed string, observer PackageObserver) (IntelligenceAssessment, error) {
	inventory, err := observer.InstalledPackages(ctx, host.Destination, host.Bastion)
	if err != nil {
		return IntelligenceAssessment{}, err
	}
	distro, codename := inventory.Release.Distribution, inventory.Release.Codename
	result := IntelligenceAssessment{
		SchemaVersion: intelligence.Version, HostID: host.ID, Release: inventory.Release, ObservedAt: time.Now().UTC(),
		InstalledPackages: len(inventory.Packages), Coverage: "package_matches_only", Findings: []PackageFinding{},
	}
	if distro != "debian" && distro != "ubuntu" {
		result.Coverage = "unsupported"
		return result, nil
	}
	var entries []intelligence.Advisory
	if feed == "" {
		snapshot, err := a.vendorIntelligence(distro, codename)
		switch {
		case errors.Is(err, ErrIntelligenceInactive):
			result.Coverage = "unavailable"
			return result, nil
		case errors.Is(err, intelligence.ErrScope):
			result.Coverage = "unsupported"
			return result, nil
		case err != nil:
			return IntelligenceAssessment{}, err
		}
		status := vendorStatus(snapshot, time.Now().UTC())
		result.Vendor, result.Freshness = &status, status.Freshness
		entries = snapshot.Advisories
	} else {
		status, advisories, err := a.signedIntelligenceAdvisories(feed)
		switch {
		case errors.Is(err, ErrIntelligenceInactive), errors.Is(err, intelligence.ErrUntrusted):
			result.Coverage = "unavailable"
			return result, nil
		case err != nil:
			return IntelligenceAssessment{}, err
		}
		result.Bundle, result.Freshness = &status, status.Freshness
		if status.Manifest.Distribution != distro || status.Manifest.Release != codename {
			result.Coverage = "unsupported"
			return result, nil
		}
		entries = advisories
	}
	return matchPackages(ctx, result, inventory.Packages, entries)
}

func (a App) signedIntelligenceAdvisories(feed string) (IntelligenceStatus, []intelligence.Advisory, error) {
	var status IntelligenceStatus
	var entries []intelligence.Advisory
	key, err := a.trustedIntelligenceKey(feed)
	if err != nil {
		return status, nil, err
	}
	err = a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		status, err = readIntelligenceSnapshot(tx, "intelligence-active-"+feed+".json", feed, key, &entries)
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return status, nil, ErrIntelligenceInactive
	}
	return status, entries, err
}

func matchPackages(ctx context.Context, assessment IntelligenceAssessment, packages []discovery.InstalledPackage, entries []intelligence.Advisory) (IntelligenceAssessment, error) {
	bySource := make(map[string][]intelligence.Advisory)
	byBinary := make(map[string][]intelligence.Advisory)
	for _, entry := range entries {
		if entry.BinaryPackage != "" {
			byBinary[entry.BinaryPackage] = append(byBinary[entry.BinaryPackage], entry)
		} else {
			bySource[entry.SourcePackage] = append(bySource[entry.SourcePackage], entry)
		}
	}
	for _, pkg := range packages {
		if err := ctx.Err(); err != nil {
			return IntelligenceAssessment{}, err
		}
		advisories, version := bySource[pkg.Source], pkg.SourceVersion
		if len(byBinary) != 0 {
			advisories, version = byBinary[pkg.Binary], pkg.BinaryVersion
		}
		if len(advisories) == 0 {
			continue
		}
		if len(assessment.Findings)+len(advisories) > maxAssessmentFindings {
			return IntelligenceAssessment{}, ErrIntelligenceFindings
		}
		assessment.MatchedPackages++
		for _, entry := range advisories {
			result := "unknown"
			switch entry.Status {
			case "affected":
				result = "affected"
			case "not_affected":
				result = "not_affected"
			case "fixed":
				result = "affected"
				if intelligence.CompareVersions(version, entry.FixedVersion) >= 0 {
					result = "installed_version_at_or_above_fix"
				}
			}
			assessment.Findings = append(assessment.Findings, PackageFinding{pkg, entry, result})
		}
	}
	slices.SortFunc(assessment.Findings, func(a, b PackageFinding) int {
		if a.Package.Binary != b.Package.Binary {
			return strings.Compare(a.Package.Binary, b.Package.Binary)
		}
		if a.Package.Architecture != b.Package.Architecture {
			return strings.Compare(a.Package.Architecture, b.Package.Architecture)
		}
		return strings.Compare(a.Advisory.ID, b.Advisory.ID)
	})
	return assessment, nil
}
