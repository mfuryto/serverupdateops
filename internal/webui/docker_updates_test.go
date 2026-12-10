package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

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
