package app

import (
	"context"
	"errors"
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
	rename := edited
	rename.ID = "another"
	if err := a.UpdateHost(edited, rename); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("changed inventory identity: %v", err)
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
	after.Environment = "lab"
	if err := a.UpdateHost(before, after); err != nil {
		t.Fatalf("metadata-only edit should remain available: %v", err)
	}
}
