package app

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var (
	ErrFindingChanged = errors.New("the selected finding changed or is no longer affected. Run assessment again")
	ErrFindingStale   = errors.New("fresh vendor data is required. Fetch vulnerability data and run assessment again")
	ErrFixUnavailable = errors.New("there is no verified APT candidate for this fix")
)

var cveAdvisoryID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
var ubuntuESMVersion = regexp.MustCompile(`[~+]esm[0-9]+$`)

func IsUbuntuESMFix(distribution, version string) bool {
	return distribution == "ubuntu" && ubuntuESMVersion.MatchString(version)
}

type APTFixRequest struct {
	Target       PlanTarget `json:"target"`
	Advisory     string     `json:"advisory"`
	Package      string     `json:"package"`
	Architecture string     `json:"architecture"`
}

type APTFix struct {
	Advisory string                 `json:"advisory"`
	Fixed    string                 `json:"fixed_version"`
	Basis    string                 `json:"version_basis"`
	Archive  discovery.APTCandidate `json:"archive"`
}

type APTFixCheck struct {
	Status           string `json:"status"`
	Installed        string `json:"installed,omitempty"`
	Candidate        string `json:"candidate,omitempty"`
	CandidateVersion string `json:"compared_candidate_version,omitempty"`
	Fix              APTFix `json:"fix"`
	AdvisoryURL      string `json:"advisory_url,omitempty"`
	FixDelivery      string `json:"fix_delivery,omitempty"`
}

type candidateObserver interface {
	APTCandidate(context.Context, string, string, string, string, string) (discovery.APTCandidate, error)
}

type APTFixTransport interface {
	APTPlanner
	PackageObserver
	candidateObserver
}

func (a App) CheckAPTFix(ctx context.Context, request APTFixRequest, securityOnly bool, transport APTFixTransport) (APTFixCheck, error) {
	check, _, err := a.assessAPTFix(ctx, request, securityOnly, transport)
	return check, err
}

func (a App) assessAPTFix(ctx context.Context, request APTFixRequest, securityOnly bool, transport APTFixTransport) (APTFixCheck, discovery.APTAssessment, error) {
	var check APTFixCheck
	var evidence discovery.APTAssessment
	host, err := a.Host(request.Target.HostID)
	if err != nil {
		return check, evidence, err
	}
	if host.PlanTarget() != request.Target {
		return check, evidence, ErrHostEdited
	}
	selector := request.Package + ":" + request.Architecture
	if request.Architecture == "all" {
		selector = request.Package
	}
	if discovery.ValidatePackage(selector) != nil || strings.Contains(request.Package, ":") {
		return check, evidence, discovery.ErrPackage
	}
	report, err := a.assessIntelligenceForHost(ctx, host, "", transport)
	if err != nil {
		return check, evidence, err
	}
	var finding *PackageFinding
	for _, match := range report.Findings {
		if match.Advisory.ID == request.Advisory && match.Package.Binary == request.Package &&
			match.Package.Architecture == request.Architecture {
			if finding != nil {
				return check, evidence, ErrFindingChanged
			}
			finding = &match
		}
	}
	if finding == nil {
		return check, evidence, ErrFindingChanged
	}
	if report.Freshness != "fresh" {
		return check, evidence, ErrFindingStale
	}
	check.Fix = APTFix{Advisory: finding.Advisory.ID, Fixed: finding.Advisory.FixedVersion, Basis: "binary"}
	if cveAdvisoryID.MatchString(check.Fix.Advisory) {
		switch report.Release.Distribution {
		case "debian":
			check.AdvisoryURL = "https://security-tracker.debian.org/tracker/" + check.Fix.Advisory
		case "ubuntu":
			check.AdvisoryURL = "https://ubuntu.com/security/" + check.Fix.Advisory
		}
	}
	if IsUbuntuESMFix(report.Release.Distribution, check.Fix.Fixed) {
		check.FixDelivery = "ubuntu_esm"
	}
	if finding.Advisory.BinaryPackage == "" {
		check.Fix.Basis = "source"
	}
	if finding.Result == "installed_version_at_or_above_fix" {
		check.Status = "fixed_version_installed"
		check.Installed = finding.Package.BinaryVersion
		return check, evidence, nil
	}
	if finding.Result != "affected" {
		return check, evidence, ErrFindingChanged
	}
	if check.Fix.Fixed == "" {
		check.Status = "no_fixed_version"
		return check, evidence, nil
	}
	evidence, err = transport.AssessAPT(ctx, host.Destination, host.Bastion, selector)
	if err != nil {
		return check, evidence, err
	}
	check.Installed, check.Candidate = evidence.Installed, evidence.Candidate
	if evidence.DPKG == nil || evidence.DPKG.Architecture != request.Architecture || evidence.Package != request.Package ||
		evidence.Installed != finding.Package.BinaryVersion || evidence.Support.Distribution != report.Release.Distribution ||
		evidence.Support.Codename != report.Release.Codename {
		return check, evidence, ErrFindingChanged
	}
	switch {
	case evidence.Relation != "newer" || !evidence.CandidateInCachedIndex:
		check.Status = "no_newer_candidate"
		return check, evidence, nil
	case !eligibleAPTSource(evidence.CandidateSources, securityOnly):
		check.Status = "no_eligible_source"
		return check, evidence, nil
	}
	canonicalSelector := evidence.Package + ":" + evidence.LookupArchitecture
	archive, err := transport.APTCandidate(ctx, host.Destination, host.Bastion, canonicalSelector, check.Candidate, request.Architecture)
	if errors.Is(err, discovery.ErrAPTCandidate) {
		check.Status = "candidate_unverified"
		return check, evidence, nil
	}
	if err != nil {
		return check, evidence, err
	}
	check.Fix.Archive = archive
	check.CandidateVersion = check.Candidate
	if check.Fix.Basis == "source" {
		if archive.Source != finding.Advisory.SourcePackage {
			check.Status = "candidate_unverified"
			return check, evidence, nil
		}
		check.CandidateVersion = archive.SourceVersion
	}
	if !intelligence.ValidVersion(check.CandidateVersion) ||
		intelligence.CompareVersions(check.CandidateVersion, check.Fix.Fixed) < 0 {
		check.Status = "candidate_below_fix"
		return check, evidence, nil
	}
	check.Status = "candidate_fixes"
	return check, evidence, nil
}

func (a App) CreateAPTFixPlan(ctx context.Context, request APTFixRequest, reviewed APTFixCheck, securityOnly bool, execution *ExecutionSpec, transport APTFixTransport) (PlanRecord, error) {
	if execution != nil && (!rolloutwire.ValidService(execution.Service) ||
		!rolloutwire.ValidDigest(execution.Artifact) || rolloutwire.ValidateHostKey(execution.HostKey) != nil) {
		return PlanRecord{}, ErrFixUnavailable
	}
	planner, err := pinPlanTransport(execution, transport)
	if err != nil {
		return PlanRecord{}, err
	}
	pinned, ok := planner.(APTFixTransport)
	if !ok {
		return PlanRecord{}, ErrFixUnavailable
	}
	check, evidence, err := a.assessAPTFix(ctx, request, securityOnly, pinned)
	if err != nil {
		return PlanRecord{}, err
	}
	if check.Status != "candidate_fixes" || check != reviewed ||
		(execution != nil && execution.Artifact != check.Fix.Archive.SHA256) {
		return PlanRecord{}, ErrFixUnavailable
	}
	pkg, err := planUpgrade(ctx, request.Target, evidence, securityOnly, pinned)
	if err != nil {
		return PlanRecord{}, err
	}
	return a.saveAPTPlan(ctx, request.Target, pkg, securityOnly, execution, &check.Fix)
}

func verifyPlanFix(ctx context.Context, plan UpdatePlan, transport APTPlanner) error {
	if plan.Fix == nil {
		return nil
	}
	observer, ok := transport.(candidateObserver)
	if !ok {
		return ErrFixUnavailable
	}
	archive, err := observer.APTCandidate(ctx, plan.Target.Destination, plan.Target.Bastion,
		plan.Package.Selector, plan.Package.Candidate, plan.Package.Architecture)
	if err != nil || archive != plan.Fix.Archive ||
		(plan.Execution != nil && plan.Execution.Artifact != archive.SHA256) {
		return ErrPlanDrift
	}
	return nil
}
