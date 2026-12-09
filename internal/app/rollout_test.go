package app

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type rolloutFixture struct {
	fixturePlanner
	calls []string
	reply func(string, rolloutwire.Request) (rolloutwire.Result, error)
}

func (r *rolloutFixture) PinHostKey(string) (discovery.PinnedAPT, error) { return r, nil }

func (r *rolloutFixture) RunAPTTransaction(_ context.Context, host, _ string, req rolloutwire.Request) (rolloutwire.Result, error) {
	r.calls = append(r.calls, req.Operation+":"+host)
	return r.reply(host, req)
}

func verifiedReply(_ string, req rolloutwire.Request) (rolloutwire.Result, error) {
	return rolloutwire.Result{Version: 1, Plan: req.Plan, Status: "verified", PackageInstalled: true, ServiceActive: true, NewInvocation: true, DPKGAuditClean: true}, nil
}

func rolloutPlans(t *testing.T) (App, *rolloutFixture, []string) {
	t.Helper()
	a, planner := planFixture(t)
	if err := a.AddHost(Host{ID: "second", Destination: "second-target"}); err != nil {
		t.Fatal(err)
	}
	transport := &rolloutFixture{fixturePlanner: planner, reply: verifiedReply}
	var plans []string
	for i, id := range []string{"fixture", "second"} {
		blob := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), []byte(strings.Repeat(string(rune('a'+i)), 32))...)
		spec := &ExecutionSpec{
			HostKey:  "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob),
			Artifact: strings.Repeat("a", 64), Service: "test.service",
		}
		plan, err := a.CreatePlanWithExecution(context.Background(), id, "example", true, spec, transport)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApprovePlan(context.Background(), plan.Digest, transport); err != nil {
			t.Fatal(err)
		}
		plans = append(plans, plan.Digest)
	}
	return a, transport, plans
}

func TestRolloutCanaryAndDurableIntent(t *testing.T) {
	a, transport, plans := rolloutPlans(t)
	id := rolloutID(plans)
	transport.reply = func(host string, req rolloutwire.Request) (rolloutwire.Result, error) {
		if req.Operation == "apply" {
			status, err := a.RolloutStatus(id)
			if err != nil {
				t.Fatal(err)
			}
			index := 0
			if host == "second-target" {
				index = 1
			}
			if status.Hosts[index].State != "dispatching" || (index == 1 && status.Hosts[0].State != "verified") {
				t.Fatalf("dispatched without durable intent or verified canary: %+v", status)
			}
		}
		return verifiedReply(host, req)
	}
	job, err := a.StartRollout(context.Background(), plans, transport)
	if err != nil || !job.Hosts[0].Canary || job.Hosts[1].Canary || job.Hosts[1].State != "verified" ||
		!reflect.DeepEqual(transport.calls, []string{"apply:target", "status:target", "apply:second-target"}) {
		t.Fatalf("unexpected orchestration: %+v, calls %v (%v)", job, transport.calls, err)
	}
	if _, err := a.StartRollout(context.Background(), plans, transport); !errors.Is(err, ErrRolloutExists) {
		t.Fatalf("reused approved plans: %v", err)
	}
}

func TestInterruptedRolloutRequiresReconciliation(t *testing.T) {
	a, transport, plans := rolloutPlans(t)
	ctx := context.Background()
	transport.reply = func(_ string, _ rolloutwire.Request) (rolloutwire.Result, error) {
		return rolloutwire.Result{}, context.DeadlineExceeded
	}
	job, err := a.StartRollout(ctx, plans, transport)
	if !errors.Is(err, ErrRolloutPaused) || job.Hosts[0].State != "unknown" || job.Hosts[1].State != "pending" {
		t.Fatalf("unexpected interruption: %+v (%v)", job, err)
	}
	if _, err := a.ContinueRollout(ctx, job.ID, transport); !errors.Is(err, ErrRolloutPaused) || len(transport.calls) != 1 {
		t.Fatalf("replayed ambiguous dispatch: %v (%v)", transport.calls, err)
	}
	transport.reply = verifiedReply
	job, err = a.ReconcileRollout(ctx, job.ID, transport)
	if err != nil || job.Hosts[0].State != "verified" || job.Hosts[1].State != "pending" ||
		!reflect.DeepEqual(transport.calls, []string{"apply:target", "status:target"}) {
		t.Fatalf("reconciliation dispatched a new action: %+v (%v)", job, err)
	}
	job, err = a.ContinueRollout(ctx, job.ID, transport)
	if err != nil || job.Hosts[1].State != "verified" ||
		!reflect.DeepEqual(transport.calls, []string{"apply:target", "status:target", "status:target", "apply:second-target"}) {
		t.Fatalf("unexpected continuation: %+v (%v)", job, err)
	}
}

func TestCanaryFailureAndPrivilegeDenialStopFollowers(t *testing.T) {
	for _, state := range []string{"failed", "denied", "needs_reboot"} {
		t.Run(state, func(t *testing.T) {
			a, transport, plans := rolloutPlans(t)
			transport.reply = func(_ string, req rolloutwire.Request) (rolloutwire.Result, error) {
				return rolloutwire.Result{Version: 1, Plan: req.Plan, Status: state, RebootRequired: state == "needs_reboot"}, nil
			}
			job, err := a.StartRollout(context.Background(), plans, transport)
			if !errors.Is(err, ErrRolloutFailed) || job.Hosts[0].State != state ||
				job.Hosts[1].State != "pending" || len(transport.calls) != 1 {
				t.Fatalf("canary failure did not stop rollout: %+v (%v)", job, err)
			}
		})
	}
}
