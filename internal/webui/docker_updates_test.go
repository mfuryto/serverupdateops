package webui

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

func TestComposeReadinessDistinguishesManagedFilesFromMovedProject(t *testing.T) {
	d, transport := newUpdateFixture(t)
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	project, err := d.app.RegisterCompose(t.Context(), host.ID, "lab", "/srv/lab", []string{"/srv/lab/compose.yaml"}, false, transport)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(project)
	if err != nil {
		t.Fatal(err)
	}
	container := discovery.DockerContainer{
		ComposeProject: "lab", ComposeService: "web", ComposeDirectory: project.Directory, ComposeFiles: "-",
		ComposeRegistration: fmt.Sprintf("%x", sha256.Sum256(payload)),
	}
	if err := d.ensureAgentComposeProject(t.Context(), host, discovery.DockerSnapshot{}, container, transport); err != nil {
		t.Fatalf("a service recreated from its registered model was marked as moved: %v", err)
	}
	container.ComposeDirectory = "/opt/compose/lab"
	container.ComposeFiles = "/opt/compose/lab/compose.yaml"
	err = d.ensureAgentComposeProject(t.Context(), host, discovery.DockerSnapshot{}, container, transport)
	if !errors.Is(err, errAgentComposeMoved) || !strings.Contains(updateError(err), "Verify project location…") {
		t.Fatalf("moved project did not get actionable guidance: %v (%q)", err, updateError(err))
	}
}

func TestManagedComposeProjectRecoversOnlyMatchingFiles(t *testing.T) {
	d, transport := newUpdateFixture(t)
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	files, err := transport.InspectComposeFiles(t.Context(), host.Destination, host.Bastion, "/srv/lab", []string{"/srv/lab/compose.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	project := app.ComposeProject{HostID: host.ID, HostRegistration: host.Registration, Name: "lab", ComposeFiles: files}
	observed := discovery.DockerContainer{
		ComposeProject: "lab", ComposeService: "web", ComposeDirectory: files.Directory, ComposeFiles: "-",
		ComposeRegistration: project.ModelRequest("web").Registration,
	}
	recovered, registered, err := d.reviewAgentComposeProject(t.Context(), host, discovery.DockerSnapshot{}, observed, transport)
	if err != nil || registered || !recovered.MatchesContainerFiles(observed) {
		t.Fatalf("could not recover the original Compose registration: %+v (%v)", recovered, err)
	}
	if projects, err := d.app.ComposeProjects(); err != nil || len(projects.Projects) != 0 {
		t.Fatalf("read-only review created a registration: %+v (%v)", projects, err)
	}
	observed.ComposeRegistration = strings.Repeat("0", 64)
	if _, _, err := d.reviewAgentComposeProject(t.Context(), host, discovery.DockerSnapshot{}, observed, transport); !errors.Is(err, errAgentComposeIdentity) {
		t.Fatalf("accepted files with a different fingerprint: %v", err)
	}
}

func TestDockerDashboardIncludesReviewedComposePaths(t *testing.T) {
	d, transport := newUpdateFixture(t)
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := d.dockerUpdateInventory(t.Context(), host.PlanTarget(), transport)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(inventory)
	if err != nil || !strings.Contains(string(wire), `"compose_directory":"/srv/lab","compose_files":["/srv/lab/compose.yaml"]`) {
		t.Fatalf("Compose paths missing from the dashboard response: %s (%v)", wire, err)
	}
}

type dockerScanFixture struct {
	*updateFixture
	snapshot    discovery.DockerSnapshot
	inspections int
}

func (f *dockerScanFixture) InspectDocker(context.Context, string, string) (discovery.DockerSnapshot, error) {
	f.inspections++
	return f.snapshot, nil
}

type dockerScanResolver struct{}

func (dockerScanResolver) Resolve(_ context.Context, ref registry.Reference, platform registry.Platform) (registry.Resolved, error) {
	if ref.Repository == "private" {
		return registry.Resolved{}, registry.TokenOriginError{Registry: ref.Registry, Origin: "https://auth.example.invalid"}
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	if ref.Repository == "newer" && ref.Selector == "stable" {
		digest = "sha256:" + strings.Repeat("b", 64)
	}
	return registry.Resolved{ReferenceDigest: digest, ManifestDigest: digest, ConfigDigest: digest, Platform: platform}, nil
}

func TestCheckAllDockerUpdatesUsesOneSnapshotAndKeepsFailuresLocal(t *testing.T) {
	d, base := newUpdateFixture(t)
	const registryName = "registry.example.invalid/"
	config := "sha256:" + strings.Repeat("a", 64)
	snapshot := discovery.DockerSnapshot{Images: []discovery.DockerImage{{
		ID: config, OS: "linux", Architecture: "amd64", MetadataStatus: "observed",
		RepoDigests: []string{registryName + "newer@" + config},
	}}}
	for i, reference := range []string{
		registryName + "newer:stable", registryName + "current:stable", registryName + "private:stable",
		registryName + "pinned@" + config, config,
	} {
		id := strings.Repeat(string(rune('0'+i)), 64)
		snapshot.Containers = append(snapshot.Containers, discovery.DockerContainer{
			ID: id, Name: "fixture-" + id[:1], State: "running", Health: "healthy", ImageID: config, ImageReference: reference,
		})
	}
	snapshot.Containers[0].ComposeProject, snapshot.Containers[0].ComposeService = "lab", "web"
	transport := &dockerScanFixture{updateFixture: base, snapshot: snapshot}
	d.transport = transport
	d.registryFor = func(string) registry.Resolver { return dockerScanResolver{} }
	target := app.PlanTarget{HostID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}
	job := postUpdate(t, d, "docker-check-all", map[string]any{"target": target}, http.StatusAccepted)
	scan, ok := job.Result.(dockerUpdateScan)
	if !ok || job.Error != "" || len(scan.Images) != 5 || len(scan.Checks) != 5 ||
		transport.inspections != 1 || len(base.calls) != 0 {
		t.Fatalf("unexpected scan: %+v (inventory reads %d, writes %v)", job, transport.inspections, base.calls)
	}
	for i, status := range []string{"available", "current", "failed", "pinned", "local"} {
		if got := scan.Checks[snapshot.Containers[i].ID]; got.Status != status {
			t.Fatalf("container %d status = %+v, want %s", i, got, status)
		}
	}
	if candidate := scan.Checks[snapshot.Containers[0].ID]; candidate.Check == nil ||
		candidate.Check.DigestImage != registryName+"newer@sha256:"+strings.Repeat("b", 64) || !candidate.Check.Tracked {
		t.Fatalf("verified Compose candidate lost: %+v", candidate)
	}
	if failed := scan.Checks[snapshot.Containers[2].ID]; !failed.Issuer || !strings.Contains(failed.Error, "https://auth.example.invalid") {
		t.Fatalf("issuer error lost: %+v", failed)
	}
	wire, err := json.Marshal(scan)
	if err != nil || !strings.Contains(string(wire), `"target":`) || !strings.Contains(string(wire), `"checks":`) {
		t.Fatalf("scan unavailable to the browser: %s (%v)", wire, err)
	}
	postUpdate(t, d, "docker-check-all", map[string]any{"target": target, "token_origin": "https://auth.example.invalid"}, http.StatusBadRequest)
	job = postUpdate(t, d, "docker-check-all", map[string]any{"target": target, "compose_only": true}, http.StatusAccepted)
	scan, ok = job.Result.(dockerUpdateScan)
	if !ok || job.Error != "" || len(scan.Images) != 5 || len(scan.Checks) != 1 ||
		scan.Checks[snapshot.Containers[0].ID].Status != "available" || transport.inspections != 2 || len(base.calls) != 0 {
		t.Fatalf("Compose-only check did not preserve inventory and restrict registry checks: %+v", job)
	}
}

func TestAgentImageUpdateRequiresApprovedDigest(t *testing.T) {
	d, _ := newUpdateFixture(t)
	container := strings.Repeat("a", 64)
	image := "registry-1.docker.io/library/nginx@sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		fields string
		code   int
	}{
		{`"container":"` + container + `","approve_image":true`, http.StatusBadRequest},
		{`"container":"` + container + `","image":"` + image + `"`, http.StatusForbidden},
	} {
		req := authenticatedRequest(http.MethodPost, "/api/maintenance/agent-image-update", "{"+tc.fields+"}")
		res := httptest.NewRecorder()
		d.ServeHTTP(res, req)
		if res.Code != tc.code {
			t.Fatalf("got %d, want %d: %s", res.Code, tc.code, res.Body)
		}
	}
}

type dockerUpdateFixture struct {
	*updateFixture
	tag string
}

func (f dockerUpdateFixture) InspectDocker(ctx context.Context, dest, bastion string) (discovery.DockerSnapshot, error) {
	snapshot, err := f.updateFixture.InspectDocker(ctx, dest, bastion)
	row := &snapshot.Containers[0]
	row.ImageReference = "nginx:" + f.tag
	row.ComposeProject, row.ComposeService = "", ""
	snapshot.Images[0].RepoDigests = []string{"nginx@sha256:" + strings.Repeat("a", 64)}
	return snapshot, err
}

type dockerUpdateResolver struct {
	calls    int
	tags     []string
	tagCalls int
}

func (f *dockerUpdateResolver) ListTags(_ context.Context, _ registry.Reference) (registry.Tags, error) {
	f.tagCalls++
	return registry.Tags{Names: f.tags}, nil
}

func (f *dockerUpdateResolver) Resolve(_ context.Context, ref registry.Reference, platform registry.Platform) (registry.Resolved, error) {
	f.calls++
	digest := ref.Selector
	if ref.Selector == "stable" || ref.Selector == "1.3" {
		digest = "sha256:" + strings.Repeat("b", 64)
	} else if ref.Selector == "1.2" {
		digest = "sha256:" + strings.Repeat("a", 64)
	}
	config := "sha256:" + strings.Repeat("a", 64)
	if digest == "sha256:"+strings.Repeat("b", 64) {
		config = "sha256:" + strings.Repeat("b", 64)
	}
	return registry.Resolved{
		ReferenceDigest: digest, ManifestDigest: digest, ConfigDigest: config, Platform: platform,
	}, nil
}

func TestStandaloneDockerImageComparison(t *testing.T) {
	d, fixture := newUpdateFixture(t)
	d.transport = dockerUpdateFixture{fixture, "stable"}
	resolver := &dockerUpdateResolver{}
	d.registryFor = func(string) registry.Resolver { return resolver }
	target := app.PlanTarget{HostID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}
	job := postUpdate(t, d, "docker-inventory", map[string]any{"target": target}, 202)
	inventory, ok := job.Result.(dockerUpdateInventory)
	images := inventory.Images
	if !ok || job.Error != "" || len(images) != 1 || images[0].Suggested != "registry-1.docker.io/library/nginx:stable" ||
		images[0].ComposeReady || resolver.calls != 0 {
		t.Fatalf("inventory did not remain local and standalone: %+v (registry calls %d)", job, resolver.calls)
	}
	job = postUpdate(t, d, "docker-compare", map[string]any{
		"target": target, "container": images[0].Container.ID, "image": images[0].Suggested,
	}, 202)
	checked, ok := job.Result.(dockerUpdateComparison)
	if !ok || job.Error != "" || checked.Comparison.ManifestComparison != "different" ||
		checked.Comparison.Registry.Platform.Architecture != "amd64" || checked.Comparison.ComposeProject != "" ||
		checked.DigestImage != "registry-1.docker.io/library/nginx@sha256:"+strings.Repeat("b", 64) ||
		resolver.calls != 2 || len(fixture.calls) != 0 {
		t.Fatalf("unexpected standalone comparison: %+v (%s)", checked, job.Error)
	}
}

func TestCheckDockerUpdateUsesTrackedTagWithoutExtraInput(t *testing.T) {
	for _, tc := range []struct {
		tag              string
		available        []string
		wantTagCalls     int
		wantCandidateTag bool
	}{
		{"stable", nil, 0, false},
		{"1.2", []string{"1.3", "2.0"}, 1, true},
		{"1.2", []string{"2.0"}, 1, false},
	} {
		d, fixture := newUpdateFixture(t)
		d.transport = dockerUpdateFixture{fixture, tc.tag}
		resolver := &dockerUpdateResolver{tags: tc.available}
		d.registryFor = func(string) registry.Resolver { return resolver }
		target := app.PlanTarget{HostID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}
		job := postUpdate(t, d, "docker-check-update", map[string]any{
			"target": target, "container": strings.Repeat("0", 64),
		}, 202)
		got, ok := job.Result.(dockerUpdateCheck)
		if !ok || job.Error != "" || resolver.tagCalls != tc.wantTagCalls {
			t.Fatalf("%v: check failed: %+v, tag calls %d", tc, job, resolver.tagCalls)
		}
		if tc.wantCandidateTag {
			if got.Tags == nil || !strings.HasSuffix(got.Tags.CandidateTag, ":1.3") || got.Comparison != nil {
				t.Fatalf("expected newest compatible tag: %+v", got)
			}
		} else if got.Tags != nil || got.Comparison == nil ||
			!strings.HasSuffix(got.Comparison.RegistryReference, ":"+tc.tag) || got.DigestImage == "" {
			t.Fatalf("expected tracked image comparison: %+v", got)
		}
	}
}
