package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

type fixFixture struct {
	fixturePlanner
	packageObserverFunc
	archive discovery.APTCandidate
}

func (f fixFixture) APTCandidate(context.Context, string, string, string, string, string) (discovery.APTCandidate, error) {
	return f.archive, nil
}

func TestAPTFixUsesSourceVersionAndBindsArchive(t *testing.T) {
	a, planner := planFixture(t)
	now := time.Now().UTC()
	snapshot := intelligence.VendorSnapshot{
		SchemaVersion: 1, Distribution: "debian", Release: "trixie", Source: intelligence.DebianURL,
		SourceSHA256: intelligence.Fingerprint([]byte("synthetic")), FetchedAt: now, SourceModified: now.Add(-time.Minute),
		Advisories: []intelligence.Advisory{{ID: "CVE-2026-0101", SourcePackage: "example-src", Status: "fixed", FixedVersion: "2.0-1", Severity: "high"}},
	}
	if _, err := a.activateVendorIntelligence(snapshot); err != nil {
		t.Fatal(err)
	}
	release := discovery.ReleaseSupport{Distribution: "debian", Version: "13", Codename: "trixie"}
	planner.evidence.Support = release
	planner.evidence.Candidate = "2.0-1+b2"
	transport := fixFixture{
		fixturePlanner: planner,
		packageObserverFunc: func(context.Context, string, string) (discovery.PackageInventory, error) {
			return discovery.PackageInventory{
				Release: release, Packages: []discovery.InstalledPackage{{
					Binary: "example", Architecture: "amd64", BinaryVersion: "1.0", Source: "example-src", SourceVersion: "1.0",
				}},
			}, nil
		},
		archive: discovery.APTCandidate{Source: "example-src", SourceVersion: "1.9-1", SHA256: strings.Repeat("a", 64)},
	}
	request := APTFixRequest{
		Target:   PlanTarget{HostID: "fixture", Destination: "target", Bastion: "jump"},
		Advisory: "CVE-2026-0101", Package: "example", Architecture: "amd64",
	}
	check, err := a.CheckAPTFix(t.Context(), request, true, transport)
	if err != nil || check.Status != "candidate_below_fix" {
		t.Fatalf("binary version was treated as the source fix: %+v (%v)", check, err)
	}
	if _, err := a.CreateAPTFixPlan(t.Context(), request, check, true, nil, transport); !errors.Is(err, ErrFixUnavailable) {
		t.Fatalf("created a fix plan for an unfixed candidate: %v", err)
	}
	transport.archive.SourceVersion = "2.0-1"
	check, err = a.CheckAPTFix(t.Context(), request, true, transport)
	if err != nil || check.Status != "candidate_fixes" {
		t.Fatalf("did not identify the fixed candidate: %+v (%v)", check, err)
	}
	plan, err := a.CreateAPTFixPlan(t.Context(), request, check, true, nil, transport)
	if err != nil || plan.Plan.Fix == nil || plan.Plan.Fix.Archive != transport.archive {
		t.Fatalf("plan did not bind its archive: %+v (%v)", plan, err)
	}
	transport.archive.SHA256 = strings.Repeat("b", 64)
	if _, err := a.ApprovePlan(t.Context(), plan.Digest, transport); !errors.Is(err, ErrPlanDrift) {
		t.Fatalf("approval accepted a changed archive: %v", err)
	}
	transport.packageObserverFunc = func(context.Context, string, string) (discovery.PackageInventory, error) {
		return discovery.PackageInventory{Release: release, Packages: []discovery.InstalledPackage{{
			Binary: "example", Architecture: "amd64", BinaryVersion: "2.0-1+b2", Source: "example-src", SourceVersion: "2.0-1",
		}}}, nil
	}
	verified, err := a.CheckAPTFix(t.Context(), request, true, transport)
	if err != nil || verified.Status != "fixed_version_installed" || verified.Installed != "2.0-1+b2" {
		t.Fatalf("fresh assessment did not verify the installed fix: %+v (%v)", verified, err)
	}
}
