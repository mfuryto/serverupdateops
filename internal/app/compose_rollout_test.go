package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

type composeExecutionFixture struct {
	composeFixture
	model    string
	requests []discovery.ComposeTransaction
	observed discovery.ComposeRuntime
	onApply  func(discovery.ComposeTransaction) (discovery.ComposeRuntime, error)
}

func (f *composeExecutionFixture) InspectComposeModel(context.Context, string, string, discovery.ComposeTransaction) (string, error) {
	return f.model, nil
}

func (f *composeExecutionFixture) RunComposeTransaction(_ context.Context, _, _ string, request discovery.ComposeTransaction) (discovery.ComposeRuntime, error) {
	f.requests = append(f.requests, request)
	if request.Operation == "status" {
		return f.observed, nil
	}
	return f.onApply(request)
}

func TestComposeRolloutInterruptedAndRollback(t *testing.T) {
	t.Run("classic", func(t *testing.T) { testComposeRolloutInterruptedAndRollback(t, false) })
	t.Run("containerd", func(t *testing.T) { testComposeRolloutInterruptedAndRollback(t, true) })
}

func testComposeRolloutInterruptedAndRollback(t *testing.T, containerd bool) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	if err := a.AddHost(Host{ID: "lab", Destination: "fixture"}); err != nil {
		t.Fatal(err)
	}
	const repo = "registry.example/team/web"
	previous := repo + "@sha256:" + strings.Repeat("e", 64)
	candidate := repo + "@sha256:" + strings.Repeat("c", 64)
	config := "sha256:" + strings.Repeat("a", 64)
	sourceImageID, previousManifest, candidateManifest := config, "", ""
	if containerd {
		sourceImageID = "sha256:" + strings.Repeat("f", 64)
		previousManifest = "sha256:" + strings.Repeat("e", 64)
		candidateManifest = "sha256:" + strings.Repeat("c", 64)
	}
	baseline := strings.Repeat("0", 64)
	updated := strings.Repeat("1", 64)
	reverted := strings.Repeat("2", 64)
	f := &composeExecutionFixture{model: strings.Repeat("3", 64)}
	f.files = discovery.ComposeFiles{Directory: "/srv/lab", Files: []discovery.ComposeFile{{Path: "/srv/lab/compose.yaml", SHA256: strings.Repeat("f", 64)}}}
	f.docker = discovery.DockerSnapshot{
		Containers: []discovery.DockerContainer{{ID: baseline, Name: "lab-web-1", ImageReference: previous, ImageID: sourceImageID, ManifestDigest: previousManifest,
			State: "running", Health: "healthy", ComposeProject: "lab", ComposeService: "web", ComposeDirectory: "/srv/lab", ComposeFiles: "/srv/lab/compose.yaml"}},
		Images: []discovery.DockerImage{{ID: sourceImageID, OS: "linux", Architecture: "amd64", MetadataStatus: "observed"}},
	}
	if _, err := a.RegisterCompose(t.Context(), "lab", "lab", "/srv/lab", []string{"/srv/lab/compose.yaml"}, false, f); err != nil {
		t.Fatal(err)
	}
	registry := &pinnedComposeRegistry{}
	plan, err := a.CreateComposePlan(t.Context(), "lab", "lab", "lab-web-1", candidate, f, registry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartComposeRollout(t.Context(), plan.Digest, f, registry); !errors.Is(err, ErrComposeApproval) {
		t.Fatalf("unapproved plan was not rejected: %v", err)
	}
	if _, err := a.ApproveComposePlan(t.Context(), plan.Digest, f, registry); err != nil {
		t.Fatal(err)
	}
	f.model = strings.Repeat("4", 64)
	if _, err := a.StartComposeRollout(t.Context(), plan.Digest, f, registry); !errors.Is(err, ErrComposePlanDrift) {
		t.Fatalf("effective config drift was not rejected: %v", err)
	}
	f.model = plan.Plan.Evidence.ModelSHA256
	f.onApply = func(request discovery.ComposeTransaction) (discovery.ComposeRuntime, error) {
		persisted, err := a.ComposeRolloutStatus(plan.Digest)
		if err != nil || persisted.State != "dispatching" || request.Image != candidate || request.SourceID != baseline ||
			request.SourceConfig != sourceImageID || request.ExpiresAt.IsZero() {
			t.Fatalf("request dispatched without a valid durable reservation: %+v, %+v, %v", request, persisted, err)
		}
		imageID := request.Config
		if containerd {
			imageID = candidateManifest
		}
		f.observed = discovery.ComposeRuntime{Outcome: "observed", ID: updated, Image: candidate, Config: imageID, Manifest: candidateManifest,
			State: "running", Health: "unhealthy", Registration: request.Registration}
		return discovery.ComposeRuntime{}, errors.New("fixture lost SSH reply")
	}
	result, err := a.StartComposeRollout(t.Context(), plan.Digest, f, registry)
	if !errors.Is(err, ErrComposeRolloutUnknown) || result.State != "unknown" {
		t.Fatalf("lost reply was not durable: %+v, %v", result, err)
	}
	if _, err := a.RollbackComposeRollout(t.Context(), plan.Digest, f); !errors.Is(err, ErrComposeRollback) {
		t.Fatalf("rollback followed an unresolved dispatch: %v", err)
	}
	result, err = a.ReconcileComposeRollout(t.Context(), plan.Digest, f)
	if !errors.Is(err, ErrComposeRolloutHealth) || result.State != "unhealthy" || result.Observation.ID != updated {
		t.Fatalf("reconcile did not verify the unhealthy candidate: %+v, %v", result, err)
	}
	f.onApply = func(request discovery.ComposeTransaction) (discovery.ComposeRuntime, error) {
		if request.Operation != "rollback" || request.Image != previous || request.Config != config ||
			request.SourceImage != candidate || request.SourceID != updated {
			t.Fatalf("wrong rollback scope: %+v", request)
		}
		imageID := config
		if containerd {
			imageID = previousManifest
		}
		return discovery.ComposeRuntime{Outcome: "applied", ID: reverted, Image: previous, Config: imageID, Manifest: previousManifest,
			State: "running", Health: "healthy", Registration: request.Registration}, nil
	}
	result, err = a.RollbackComposeRollout(t.Context(), plan.Digest, f)
	if err != nil || result.State != "rolled_back" || result.Observation.ID != reverted || result.RollbackOperatorUID == nil {
		t.Fatalf("rollback was not independently recorded and verified: %+v, %v", result, err)
	}
	operations := []string{"apply", "status", "status", "rollback"}
	if len(f.requests) != len(operations) {
		t.Fatalf("unexpected dispatches: %+v", f.requests)
	}
	for i, op := range operations {
		if f.requests[i].Operation != op {
			t.Fatalf("unexpected dispatch: %+v", f.requests[i])
		}
	}
}
