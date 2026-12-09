package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

type pinnedComposeRegistry struct {
	index bool
}

func (r *pinnedComposeRegistry) Resolve(_ context.Context, ref registry.Reference, platform registry.Platform) (registry.Resolved, error) {
	result := registry.Resolved{ReferenceDigest: ref.Selector, ManifestDigest: ref.Selector, Platform: platform}
	result.ConfigDigest = "sha256:" + strings.Repeat("a", 64)
	if strings.HasSuffix(ref.Selector, "c") {
		result.ConfigDigest = "sha256:" + strings.Repeat("b", 64)
		if r.index {
			result.ManifestDigest = "sha256:" + strings.Repeat("d", 64)
		}
	}
	return result, nil
}

func TestComposePlanApproval(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	if err := a.AddHost(Host{ID: "lab", Destination: "fixture", Bastion: "jump"}); err != nil {
		t.Fatal(err)
	}
	const repo = "registry.example/team/web"
	oldDigest := "sha256:" + strings.Repeat("e", 64)
	candidate := repo + "@sha256:" + strings.Repeat("c", 64)
	config := "sha256:" + strings.Repeat("a", 64)
	id := strings.Repeat("0", 64)
	fixture := &composeFixture{
		files: discovery.ComposeFiles{Directory: "/srv/lab", Files: []discovery.ComposeFile{
			{Path: "/srv/lab/compose.yml", SHA256: strings.Repeat("1", 64)},
		}},
		docker: discovery.DockerSnapshot{
			Containers: []discovery.DockerContainer{{
				ID: id, Name: "lab-web-1", ImageID: config, ImageReference: repo + "@" + oldDigest,
				State: "running", Health: "healthy", ComposeProject: "lab", ComposeService: "web",
				ComposeDirectory: "/srv/lab", ComposeFiles: "/srv/lab/compose.yml",
			}},
			Images: []discovery.DockerImage{{
				ID: config, OS: "linux", Architecture: "amd64", MetadataStatus: "observed",
			}},
		},
	}
	if _, err := a.RegisterCompose(t.Context(), "lab", "lab", fixture.files.Directory, []string{fixture.files.Files[0].Path}, false, fixture); err != nil {
		t.Fatal(err)
	}
	resolver := &pinnedComposeRegistry{}
	create := func(image string) (ComposePlanRecord, error) {
		return a.CreateComposePlan(t.Context(), "lab", "lab", "lab-web-1", image, fixture, resolver)
	}
	if _, err := create(repo + ":mutable"); !errors.Is(err, ErrComposePinnedImage) {
		t.Fatalf("tag was accepted: %v", err)
	}
	resolver.index = true
	if _, err := create(candidate); !errors.Is(err, ErrComposePinnedImage) {
		t.Fatalf("index was accepted as the exact platform image: %v", err)
	}
	resolver.index = false
	if _, err := create(repo + "@" + oldDigest); !errors.Is(err, ErrComposeNoChange) {
		t.Fatalf("no-op plan was accepted: %v", err)
	}
	replica := fixture.docker.Containers[0]
	replica.ID = strings.Repeat("2", 64)
	replica.Name = "lab-web-2"
	fixture.docker.Containers = append(fixture.docker.Containers, replica)
	if _, err := create(candidate); !errors.Is(err, ErrComposeBaseline) {
		t.Fatalf("ambiguous service was accepted: %v", err)
	}
	fixture.docker.Containers = fixture.docker.Containers[:1]
	record, err := create(candidate)
	if err != nil || record.Approval != nil || record.Plan.Evidence.PreviousImage != repo+"@"+oldDigest ||
		record.Plan.Evidence.CandidateImage != candidate || record.Plan.Evidence.Target.Bastion != "jump" || record.Plan.Evidence.ContainerID != id {
		t.Fatalf("unexpected plan: %+v (%v)", record, err)
	}
	if err := record.checkTime(record.Plan.CreatedAt.Add(planLifetime)); !errors.Is(err, ErrPlanExpired) {
		t.Fatalf("expiration was not enforced: %v", err)
	}
	fixture.docker.Containers[0].Health = "unhealthy"
	if _, err := a.ApproveComposePlan(t.Context(), record.Digest, fixture, resolver); !errors.Is(err, ErrComposeBaseline) {
		t.Fatalf("unhealthy service was approved: %v", err)
	}
	fixture.docker.Containers[0].Health = "healthy"
	fixture.files.Files[0].SHA256 = strings.Repeat("2", 64)
	if _, err := a.ApproveComposePlan(t.Context(), record.Digest, fixture, resolver); !errors.Is(err, ErrComposeDrift) {
		t.Fatalf("changed files were approved: %v", err)
	}
	fixture.files.Files[0].SHA256 = strings.Repeat("1", 64)
	saved, err := a.ApproveComposePlan(t.Context(), record.Digest, fixture, resolver)
	if err != nil || saved.Approval == nil || saved.Approval.PlanDigest != record.Digest ||
		saved.Approval.ApprovedAt.After(time.Now()) {
		t.Fatalf("missing or invalid local approval: %+v (%v)", saved, err)
	}
	reread, err := a.ComposePlan(record.Digest)
	if err != nil || reread.Approval == nil || !reread.Approval.ApprovedAt.Equal(saved.Approval.ApprovedAt) {
		t.Fatalf("approval not stored: %+v (%v)", reread, err)
	}

	path := filepath.Join(string(a.StateDir), composePlanFilename(record.Digest))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"service": "web"`, `"service": "other"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ComposePlan(record.Digest); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("tampered plan was accepted: %v", err)
	}
}
