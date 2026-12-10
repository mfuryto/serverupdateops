package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

type composeFixture struct {
	files  discovery.ComposeFiles
	docker discovery.DockerSnapshot
}

func (f *composeFixture) InspectComposeFiles(context.Context, string, string, string, []string) (discovery.ComposeFiles, error) {
	result := f.files
	result.Files = append([]discovery.ComposeFile(nil), f.files.Files...)
	return result, nil
}

func (f *composeFixture) InspectDocker(context.Context, string, string) (discovery.DockerSnapshot, error) {
	return f.docker, nil
}

type registryFixture struct {
	refs     []registry.Reference
	platform registry.Platform
}

func (f *registryFixture) Resolve(_ context.Context, ref registry.Reference, platform registry.Platform) (registry.Resolved, error) {
	f.refs = append(f.refs, ref)
	f.platform = platform
	config := "sha256:" + strings.Repeat("c", 64)
	manifest := "sha256:" + strings.Repeat("b", 64)
	if registry.ValidDigest(ref.Selector) {
		config = "sha256:" + strings.Repeat("a", 64)
		manifest = "sha256:" + strings.Repeat("d", 64)
	}
	return registry.Resolved{ReferenceDigest: manifest, ManifestDigest: manifest, ConfigDigest: config, Platform: platform}, nil
}

func TestPinnedTagAndContainerdImageID(t *testing.T) {
	index := "sha256:" + strings.Repeat("e", 64)
	oldManifest := "sha256:" + strings.Repeat("d", 64)
	container := discovery.DockerContainer{
		ID: strings.Repeat("1", 64), ImageID: index, ManifestDigest: oldManifest,
		ImageReference: "registry.example/team/web:stable@" + index,
	}
	snapshot := discovery.DockerSnapshot{Images: []discovery.DockerImage{{
		ID: index, OS: "linux", Architecture: "amd64", MetadataStatus: "observed",
	}}}
	got, err := CheckDockerUpdate(t.Context(), Host{ID: "fixture"}, container.ID, &composeFixture{
		docker: discovery.DockerSnapshot{Containers: []discovery.DockerContainer{container}, Images: snapshot.Images},
	}, &registryFixture{})
	if err != nil || got.Comparison == nil || got.Comparison.ObservedManifest != oldManifest ||
		got.Comparison.ObservedConfigDigest != "sha256:"+strings.Repeat("a", 64) ||
		got.Comparison.RegistryReference != "registry.example/team/web:stable" ||
		got.Comparison.ManifestComparison != "different" || got.Comparison.ConfigComparison != "different" {
		t.Fatalf("failed to compare the tracked tag against the running platform manifest: %+v (%v)", got, err)
	}
}

func TestRegisteredComposeDigestComparison(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config"))}
	if err := a.AddHost(Host{ID: "lab", Destination: "fixture", Bastion: "jump"}); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	config := "sha256:" + hash
	pinned := "registry.example/team/web@sha256:" + strings.Repeat("d", 64)
	foreign := "foreign.example/team/web@sha256:" + strings.Repeat("f", 64)
	fixture := &composeFixture{
		files: discovery.ComposeFiles{Directory: "/srv/lab", Files: []discovery.ComposeFile{
			{Path: "/srv/lab/compose.yml", SHA256: hash},
		}},
		docker: discovery.DockerSnapshot{
			Containers: []discovery.DockerContainer{{
				ID: strings.Repeat("b", 64), Name: "lab-web-1", ImageID: config, ImageReference: foreign,
				State: "exited", ComposeProject: "lab", ComposeService: "web",
				ComposeDirectory: "/srv/lab", ComposeFiles: "/srv/lab/compose.yml",
			}},
			Images: []discovery.DockerImage{{
				ID: config, OS: "linux", Architecture: "arm", Variant: "v7",
				RepoDigests: []string{pinned, foreign}, MetadataStatus: "observed",
			}},
		},
	}
	ctx := context.Background()
	reg := &registryFixture{}
	compare := func() (ImageComparison, error) {
		return a.CompareComposeImage(ctx, "lab", "lab", "lab-web-1", "registry.example/team/web:stable", fixture, reg)
	}
	if _, err := compare(); !errors.Is(err, ErrComposeMissing) {
		t.Fatalf("unregistered project accepted: %v", err)
	}
	if _, err := a.RegisterCompose(ctx, "lab", "lab", "/srv/lab", []string{"/srv/lab/compose.yml"}, false, fixture); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RegisterCompose(ctx, "lab", "lab", "/srv/lab", []string{"/srv/lab/compose.yml"}, false, fixture); !errors.Is(err, ErrComposeExists) {
		t.Fatalf("existing registration overwritten: %v", err)
	}
	result, err := compare()
	if err != nil || result.ManifestComparison != "different" || result.ConfigComparison != "different" ||
		result.ContainerState != "exited" || result.ComposeService != "web" || reg.platform != (registry.Platform{OS: "linux", Architecture: "arm", Variant: "v7"}) ||
		len(reg.refs) != 2 || reg.refs[1].Registry != "registry.example" {
		t.Fatalf("unexpected comparison: %+v (%v), requests: %+v", result, err, reg.refs)
	}
	fixture.files.Files[0].SHA256 = strings.Repeat("e", 64)
	if _, err := compare(); !errors.Is(err, ErrComposeDrift) || len(reg.refs) != 2 {
		t.Fatalf("changed file did not block registry access: %v", err)
	}
	if _, err := a.RegisterCompose(ctx, "lab", "lab", "/srv/lab", []string{"/srv/lab/compose.yml"}, true, fixture); err != nil {
		t.Fatal(err)
	}
	fixture.docker.Containers[0].ComposeFiles = "/srv/lab/other.yml"
	if _, err := compare(); !errors.Is(err, ErrComposeMember) || len(reg.refs) != 2 {
		t.Fatalf("different Compose file did not block registry access: %v", err)
	}
	fixture.docker.Containers[0].ComposeFiles = "/srv/lab/compose.yml"
	fixture.docker.Images[0].RepoDigests = nil
	result, err = compare()
	if err != nil || result.ManifestComparison != "unknown" || result.ObservedManifest != "" {
		t.Fatalf("unverified local manifest treated as known: %+v (%v)", result, err)
	}
}
