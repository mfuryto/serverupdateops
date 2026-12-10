package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

type dockerRolloutFixture struct {
	base   discovery.DockerUpdateRuntime
	result discovery.DockerUpdateRuntime
	lost   bool
	writes int
}

func (f *dockerRolloutFixture) InspectDockerPinned(context.Context, string, string, string) (discovery.DockerSnapshot, error) {
	b := f.base
	return discovery.DockerSnapshot{
		Containers: []discovery.DockerContainer{{Name: b.Name, ID: b.ID, ImageID: b.Config, ImageReference: b.Image, State: b.State, Health: b.Health}},
		Images:     []discovery.DockerImage{{ID: b.Config, OS: "linux", Architecture: "amd64", MetadataStatus: "observed"}},
	}, nil
}

func (f *dockerRolloutFixture) RunDockerUpdate(_ context.Context, _, _, _ string, req discovery.DockerUpdateRequest) (discovery.DockerUpdateRuntime, error) {
	if req.Operation == "plan" {
		return f.base, nil
	}
	if req.Operation == "apply" {
		f.writes++
		if f.lost {
			return discovery.DockerUpdateRuntime{}, context.DeadlineExceeded
		}
	}
	return f.result, nil
}

type dockerPlanResolver struct{ candidate registry.Resolved }

func (f dockerPlanResolver) Resolve(context.Context, registry.Reference, registry.Platform) (registry.Resolved, error) {
	return f.candidate, nil
}

func TestDockerApprovalLostReplyAndReconciliation(t *testing.T) {
	a, _ := planFixture(t)
	transport := &dockerRolloutFixture{base: discovery.DockerUpdateRuntime{
		ID: strings.Repeat("1", 64), Name: "sample", Config: "sha256:" + strings.Repeat("a", 64),
		Image: "registry.example/team/image:1.2.3", Health: "healthy", State: "running", Outcome: "eligible", Fingerprint: strings.Repeat("2", 64),
		Networks: "app-net,side-net", NetworkDigest: strings.Repeat("4", 64),
	}}
	candidate := registry.Resolved{
		ManifestDigest: "sha256:" + strings.Repeat("b", 64), ReferenceDigest: "sha256:" + strings.Repeat("b", 64),
		ConfigDigest: "sha256:" + strings.Repeat("c", 64), Platform: registry.Platform{OS: "linux", Architecture: "amd64"},
	}
	target := PlanTarget{HostID: "fixture", Destination: "target", Bastion: "jump"}
	plan, err := a.CreateDockerUpdate(t.Context(), target, transport.base.ID, "registry.example/team/image@"+candidate.ManifestDigest,
		"registry.example/team/image:1.2.4", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		transport, dockerPlanResolver{candidate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "start", transport); !errors.Is(err, ErrDockerUpdateApproval) || transport.writes != 0 {
		t.Fatalf("unapproved mutation: %v", err)
	}
	approved, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "approve", transport)
	if err != nil || approved.State != "approved" {
		t.Fatalf("approval failed: %+v (%v)", approved, err)
	}
	transport.base.NetworkDigest = strings.Repeat("5", 64)
	if _, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "start", transport); !errors.Is(err, ErrDockerUpdateDrift) || transport.writes != 0 {
		t.Fatalf("accepted changed Docker networking: %v", err)
	}
	transport.base.NetworkDigest = plan.Plan.Baseline.NetworkDigest
	transport.lost = true
	unknown, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "start", transport)
	if !errors.Is(err, ErrDockerUpdateUnknown) || unknown.State != "unknown" {
		t.Fatalf("lost reply was not reserved: %+v (%v)", unknown, err)
	}
	if _, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "start", transport); err == nil || transport.writes != 1 {
		t.Fatal("unknown operation was dispatched again")
	}
	transport.result = discovery.DockerUpdateRuntime{
		ID: strings.Repeat("3", 64), Name: "sample", Image: plan.Plan.CandidateRef, Config: candidate.ConfigDigest,
		Health: "healthy", State: "running", Outcome: "observed", Fingerprint: transport.base.Fingerprint, Plan: plan.Digest,
		Networks: transport.base.Networks, NetworkDigest: transport.base.NetworkDigest,
	}
	if record, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "reconcile", transport); !errors.Is(err, ErrDockerUpdateUnknown) || record.State != "unknown" {
		t.Fatalf("reported success without a retained original: %+v (%v)", record, err)
	}
	transport.result.Retained = true
	transport.result.NetworkDigest = strings.Repeat("5", 64)
	if record, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "reconcile", transport); !errors.Is(err, ErrDockerUpdateUnknown) || record.State != "unknown" {
		t.Fatalf("verified replacement with a changed network: %+v (%v)", record, err)
	}
	transport.result.NetworkDigest = plan.Plan.Baseline.NetworkDigest
	verified, err := a.ManageDockerUpdate(t.Context(), plan.Digest, "reconcile", transport)
	if err != nil || verified.State != "verified" || transport.writes != 1 {
		t.Fatalf("reconciliation did not verify read-only evidence: %+v (%v)", verified, err)
	}
}

func TestLegacyDockerPlanOnlyMatchesDefaultBridge(t *testing.T) {
	legacy := discovery.DockerUpdateRuntime{}
	for _, name := range []string{"", "bridge"} {
		if !sameDockerNetwork(legacy, discovery.DockerUpdateRuntime{Networks: name}) {
			t.Fatalf("legacy plan lost bridge compatibility with %q", name)
		}
	}
	if sameDockerNetwork(legacy, discovery.DockerUpdateRuntime{Networks: "custom"}) {
		t.Fatal("legacy plan accepted an unreviewed custom network")
	}
}
