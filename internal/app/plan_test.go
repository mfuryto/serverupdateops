package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

type fixturePlanner struct {
	evidence discovery.APTAssessment
	err      error
}

func (f fixturePlanner) AssessAPT(context.Context, string, string, string) (discovery.APTAssessment, error) {
	return f.evidence, nil
}

func (f fixturePlanner) SimulateAPTUpgrade(context.Context, string, string, discovery.APTRemoteUpgrade) error {
	return f.err
}

func planFixture(t *testing.T) (App, fixturePlanner) {
	t.Helper()
	// The two stores may resolve to the same directory. Never acquire the
	// inventory lock while holding the plan write lock.
	dir := local.Store(filepath.Join(t.TempDir(), "store"))
	a := App{ConfigDir: dir, StateDir: dir}
	if err := a.AddHost(Host{ID: "fixture", Destination: "target", Bastion: "jump"}); err != nil {
		t.Fatal(err)
	}
	trusted, priority := true, 990
	return a, fixturePlanner{evidence: discovery.APTAssessment{
		Package: "example", LookupArchitecture: "amd64",
		DPKG:      &discovery.DPKGRecord{Architecture: "amd64", Status: "ii ", Version: "1.0"},
		Installed: "1.0", Candidate: "2.0", Relation: "newer",
		CandidatePriority: &priority, CandidateInCachedIndex: true,
		CandidateSources: []discovery.APTSource{{
			Origin: "Debian", SecurityPocket: "vendor_security", MetadataStatus: "fresh", APTTrusted: &trusted,
		}},
		Readiness: discovery.APTReadiness{DPKGAudit: "no_issues_reported"},
	}}
}

func TestPlanApprovalAndDrift(t *testing.T) {
	a, transport := planFixture(t)
	ctx := context.Background()
	created, err := a.CreatePlan(ctx, "fixture", "example", true, transport)
	if err != nil || created.Approval != nil || created.Plan.Target.Bastion != "jump" ||
		created.Plan.Package.Selector != "example:amd64" || len(created.Digest) != 64 {
		t.Fatalf("unexpected draft: %+v (%v)", created, err)
	}
	if _, err := a.ApprovePlan(ctx, created.Digest[:7], transport); !errors.Is(err, ErrPlanDigest) {
		t.Fatalf("abbreviated digest: %v", err)
	}

	drift := transport
	drift.evidence.Candidate = "3.0"
	if _, err := a.ApprovePlan(ctx, created.Digest, drift); !errors.Is(err, ErrPlanDrift) {
		t.Fatalf("accepted candidate drift: %v", err)
	}
	stored, err := a.Plan(created.Digest)
	if err != nil || stored.Approval != nil {
		t.Fatalf("drift created approval: %+v (%v)", stored, err)
	}

	transport.err = discovery.ErrSimulationScope
	if _, err := a.ApprovePlan(ctx, created.Digest, transport); !errors.Is(err, discovery.ErrSimulationScope) {
		t.Fatalf("accepted changed solver scope: %v", err)
	}
	transport.err = nil

	var wg sync.WaitGroup
	results := make(chan PlanRecord, 4)
	for range 4 {
		wg.Go(func() {
			approved, err := a.ApprovePlan(ctx, created.Digest, transport)
			if err != nil {
				t.Error(err)
			}
			results <- approved
		})
	}
	wg.Wait()
	close(results)
	var approvedAt time.Time
	for approved := range results {
		if approved.Approval == nil || approved.Approval.PlanDigest != created.Digest ||
			!approved.Approval.ExpiresAt.Equal(created.Plan.ExpiresAt) {
			t.Fatalf("unexpected approval: %+v", approved)
		}
		if !approvedAt.IsZero() && !approvedAt.Equal(approved.Approval.ApprovedAt) {
			t.Fatal("repeat approval rewrote the record")
		}
		approvedAt = approved.Approval.ApprovedAt
	}
}

func TestPlanRejectsExpiredAndTamperedRecords(t *testing.T) {
	a, transport := planFixture(t)
	ctx := context.Background()
	plan, err := a.CreatePlan(ctx, "fixture", "example", false, transport)
	if err != nil {
		t.Fatal(err)
	}
	expired := plan
	expired.Plan.CreatedAt = time.Now().UTC().Add(-time.Hour)
	expired.Plan.ExpiresAt = expired.Plan.CreatedAt.Add(planLifetime)
	expired.Digest, err = digestPlan(expired.Plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		return write(tx, planFilename(expired.Digest), expired)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApprovePlan(ctx, expired.Digest, transport); !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("accepted expired plan: %v", err)
	}
	if err := plan.checkTime(plan.Plan.CreatedAt.Add(-time.Second)); !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("accepted backwards clock: %v", err)
	}

	path := filepath.Join(string(a.StateDir), planFilename(plan.Digest))
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(disk), `"candidate": "2.0"`, `"candidate": "8.0"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Plan(plan.Digest); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("accepted changed plan digest: %v", err)
	}
}

func TestPlanningRejectsBlockedInputs(t *testing.T) {
	a, transport := planFixture(t)
	ctx := context.Background()
	transport.evidence.Readiness.DPKGLock = "held"
	if _, err := a.CreatePlan(ctx, "fixture", "example", false, transport); !errors.Is(err, ErrPlanNotReady) {
		t.Fatalf("expected lock blocker, got %v", err)
	}
	transport.evidence.Readiness.DPKGLock = "not_observed"
	transport.evidence.DPKG.Held = true
	if _, err := a.CreatePlan(ctx, "fixture", "example", false, transport); !errors.Is(err, ErrPlanPackage) {
		t.Fatalf("expected package blocker, got %v", err)
	}
	transport.evidence.DPKG.Held = false
	transport.evidence.CandidateSources[0].SecurityPocket = "other"
	if _, err := a.CreatePlan(ctx, "fixture", "example", true, transport); !errors.Is(err, ErrPlanSource) {
		t.Fatalf("expected security source blocker, got %v", err)
	}
}
