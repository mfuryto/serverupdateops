package app

import (
	"context"
	"errors"
	"strings"
	"testing"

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

func TestRenameAndDeleteHostReservePreviousIDs(t *testing.T) {
	a, transport := planFixture(t)
	original, err := a.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	oldPlan, err := a.CreatePlan(t.Context(), original.ID, "example", true, transport)
	if err != nil {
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
	if err := a.AddHost(original); !errors.Is(err, ErrHostRetired) {
		t.Fatalf("previous host's ID reused: %v", err)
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
	if err != nil || len(inventory.Hosts) != 0 {
		t.Fatalf("removed entry still present: %+v %v", inventory, err)
	}
	if err := a.AddHost(edited); !errors.Is(err, ErrHostRetired) {
		t.Fatalf("deleted host's ID reused: %v", err)
	}
	for _, apply := range []bool{false, true} {
		source := strings.NewReader(`{"schema_version":1,"hosts":[{"id":"renamed","destination":"target"}]}`)
		if _, err := a.ImportInventory(source, apply); !errors.Is(err, ErrHostRetired) {
			t.Fatalf("import with apply=%v accepted a retired ID: %v", apply, err)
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
