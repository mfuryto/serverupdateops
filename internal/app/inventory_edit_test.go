package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

func TestEditHostPreservesIdentityAndInvalidatesRouteApproval(t *testing.T) {
	a, transport := planFixture(t)
	original, err := a.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := a.CreatePlan(t.Context(), original.ID, "example", true, transport)
	if err != nil {
		t.Fatal(err)
	}

	edited := original
	edited.Destination = "operator@target"
	edited.Environment = "lab"
	if err := a.UpdateHost(original, edited); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateHost(original, original); !errors.Is(err, ErrHostEdited) {
		t.Fatalf("stale edit was permitted: %v", err)
	}
	host, err := a.Host(original.ID)
	if err != nil || !sameHost(host, edited) {
		t.Fatalf("wrong persisted inventory entry: %+v %v", host, err)
	}
	if _, err := a.ApprovePlan(t.Context(), plan.Digest, transport); !errors.Is(err, ErrPlanDrift) {
		t.Fatalf("previous route's plan approved: %v", err)
	}
}

func TestRenameAndDeleteHostAllowReuseWithoutOldApproval(t *testing.T) {
	a, transport := planFixture(t)
	original, err := a.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	oldPlan, err := a.CreatePlan(t.Context(), original.ID, "example", true, transport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApprovePlan(t.Context(), oldPlan.Digest, transport); err != nil {
		t.Fatal(err)
	}
	edited := original
	edited.ID = "renamed"
	edited.Environment = "lab"
	if err := a.UpdateHost(original, edited); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApprovePlan(t.Context(), oldPlan.Digest, transport); !errors.Is(err, ErrNoHost) {
		t.Fatalf("previous host's plan approved: %v", err)
	}
	if _, err := a.Plan(oldPlan.Digest); err != nil {
		t.Fatalf("previous host's plan was lost: %v", err)
	}
	if err := a.AddHost(original); err != nil {
		t.Fatalf("could not reuse the same ID and SSH route: %v", err)
	}
	reused, err := a.Host(original.ID)
	if err != nil || reused.Registration == "" {
		t.Fatalf("missing fresh registration: %+v %v", reused, err)
	}
	if _, err := a.ApprovePlan(t.Context(), oldPlan.Digest, transport); !errors.Is(err, ErrPlanDrift) {
		t.Fatalf("previous registration's approval was accepted: %v", err)
	}
	if err := a.DeleteHost(original); !errors.Is(err, ErrHostEdited) {
		t.Fatalf("stale deletion removed the new registration: %v", err)
	}

	stale := edited
	stale.Environment = "other"
	if err := a.DeleteHost(stale); !errors.Is(err, ErrHostEdited) {
		t.Fatalf("stale deletion was permitted: %v", err)
	}
	if err := a.DeleteHost(edited); err != nil {
		t.Fatal(err)
	}
	inventory, err := a.Inventory()
	if err != nil || len(inventory.Hosts) != 1 || inventory.Hosts[0].ID != original.ID {
		t.Fatalf("wrong inventory after deletion: %+v %v", inventory, err)
	}
	for _, apply := range []bool{false, true} {
		source := strings.NewReader(`{"schema_version":1,"hosts":[{"id":"renamed","destination":"target"}]}`)
		result, err := a.ImportInventory(source, apply)
		if err != nil || len(result.Additions) != 1 {
			t.Fatalf("import with apply=%v rejected reusable ID: %+v %v", apply, result, err)
		}
	}
}

func TestEditHostKeepsRouteDuringUnresolvedRollout(t *testing.T) {
	a, transport, plans := rolloutPlans(t)
	transport.reply = func(string, rolloutwire.Request) (rolloutwire.Result, error) {
		return rolloutwire.Result{}, context.DeadlineExceeded
	}
	if _, err := a.StartRollout(t.Context(), plans, transport); !errors.Is(err, ErrRolloutPaused) {
		t.Fatalf("expected unresolved test rollout: %v", err)
	}

	before, err := a.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	after := before
	after.Destination = "operator@target"
	if err := a.UpdateHost(before, after); !errors.Is(err, ErrHostRollout) {
		t.Fatalf("changed unresolved rollout route: %v", err)
	}

	after = before
	after.ID = "renamed"
	if err := a.UpdateHost(before, after); !errors.Is(err, ErrHostRollout) {
		t.Fatalf("renamed host during unresolved rollout: %v", err)
	}
	if err := a.DeleteHost(before); !errors.Is(err, ErrHostRollout) {
		t.Fatalf("removed host during unresolved rollout: %v", err)
	}
	after = before
	after.Environment = "lab"
	if err := a.UpdateHost(before, after); err != nil {
		t.Fatalf("metadata-only edit should remain available: %v", err)
	}
}

func TestReusedHostStartsWithFreshAgentAndComposeRegistration(t *testing.T) {
	a, transport := planFixture(t)
	original, err := a.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	const publicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	old, err := a.HostAgent(original.PlanTarget(), publicKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.MarkHostAgentInstalled(old); err != nil {
		t.Fatal(err)
	}
	fixture := &composeFixture{files: discovery.ComposeFiles{Directory: "/srv/lab", Files: []discovery.ComposeFile{{
		Path: "/srv/lab/compose.yaml", SHA256: strings.Repeat("a", 64),
	}}}}
	if _, err := a.RegisterCompose(t.Context(), original.ID, "lab", "/srv/lab", []string{"/srv/lab/compose.yaml"}, false, fixture); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteHost(original); err != nil {
		t.Fatal(err)
	}
	if err := a.AddHost(original); err != nil {
		t.Fatal(err)
	}
	reused, err := a.Host(original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.HasHostAgent(reused.PlanTarget()) {
		t.Fatal("reused ID inherited an agent")
	}
	if err := a.MarkHostAgentInstalled(old); !errors.Is(err, ErrHostEdited) {
		t.Fatalf("old enrollment could be changed: %v", err)
	}
	current, err := a.HostAgent(reused.PlanTarget(), publicKey, true)
	if err != nil || current.Key == old.Key || current.Installed {
		t.Fatalf("expected an independent enrollment: %v", err)
	}
	projects, err := a.ComposeProjects()
	if err != nil || len(projects.Projects) != 0 {
		t.Fatalf("prior projects still visible: %+v (%v)", projects, err)
	}
	if _, err := a.RegisterCompose(t.Context(), reused.ID, "lab", "/srv/lab", []string{"/srv/lab/compose.yaml"}, false, fixture); err != nil {
		t.Fatal(err)
	}
	plan, err := a.CreatePlan(t.Context(), reused.ID, "example", true, transport)
	if err != nil || plan.Plan.Target != reused.PlanTarget() {
		t.Fatalf("new plan does not bind the replacement registration: %+v (%v)", plan.Plan.Target, err)
	}
}
