package webui

import (
	"context"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type imageReadinessFixture struct {
	*updateFixture
	modelChecks int
	dockerOps   []string
}

func (f *imageReadinessFixture) Call(_ context.Context, _ string, _ any, output any) error {
	*output.(*string) = agentwire.ProtocolV13
	return nil
}

func (f *imageReadinessFixture) InspectComposeModel(_ context.Context, _, _ string, _ discovery.ComposeTransaction) (string, error) {
	f.modelChecks++
	return strings.Repeat("3", 64), nil
}

func (f *imageReadinessFixture) RunDockerUpdate(_ context.Context, _, _, _ string, request discovery.DockerUpdateRequest) (discovery.DockerUpdateRuntime, error) {
	f.dockerOps = append(f.dockerOps, request.Operation)
	return discovery.DockerUpdateRuntime{}, discovery.AgentError{Detail: "The container has changes in its writable layer."}
}

func TestImageReadinessChecksWithoutCreatingPlans(t *testing.T) {
	d, base := newUpdateFixture(t)
	f := &imageReadinessFixture{updateFixture: base}
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := f.InspectDocker(t.Context(), host.Destination, host.Bastion)
	if err != nil {
		t.Fatal(err)
	}
	compose := snapshot.Containers[0]
	standalone := compose
	standalone.ComposeProject, standalone.ComposeService = "", ""
	standalone.ID = strings.Repeat("9", 64)
	snapshot.Containers = append(snapshot.Containers, standalone)
	if ready := d.imageReadiness(t.Context(), host, f, "", snapshot, compose); ready.State != "ready" || f.modelChecks != 1 {
		t.Fatalf("unexpected Compose readiness: %+v (checks %d)", ready, f.modelChecks)
	}
	if projects, err := d.app.ComposeProjects(); err != nil || len(projects.Projects) != 0 {
		t.Fatalf("readiness wrote a Compose registration: %+v (%v)", projects, err)
	}
	if blocked := d.imageReadiness(t.Context(), host, f, "", snapshot, standalone); blocked.State != "blocked" ||
		!strings.Contains(blocked.Detail, "writable layer") || strings.Join(f.dockerOps, ",") != "plan" {
		t.Fatalf("unexpected Docker readiness: %+v (operations %v)", blocked, f.dockerOps)
	}
	if plans, err := d.app.DockerUpdates(); err != nil || len(plans) != 0 {
		t.Fatalf("readiness wrote a Docker plan: %+v (%v)", plans, err)
	}
}
