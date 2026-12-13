package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
)

func TestImageProgressOnlyReportsBoundedKnownStages(t *testing.T) {
	var got []agentwire.ImageStage
	writer := imageProgressWriter{report: func(stage agentwire.ImageStage) { got = append(got, stage) }}
	for _, input := range []string{
		"daemon message\nserverupdateops-image-stage-v1 pull",
		"ing_image\nserverupdateops-image-stage-v1 fabricated\n",
		strings.Repeat("x", 4096) + "serverupdateops-image-stage-v1 restoring_image\n",
		"serverupdateops-image-stage-v1 verifying_image\n",
	} {
		if n, err := writer.Write([]byte(input)); err != nil || n != len(input) {
			t.Fatalf("write progress: %d (%v)", n, err)
		}
	}
	if want := []agentwire.ImageStage{"pulling_image", "verifying_image"}; !slices.Equal(got, want) {
		t.Fatalf("progress = %v, want %v", got, want)
	}
}

func TestDockerUpdateScriptReturnsFixedDiagnostic(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", dockerUpdateCommand)
	cmd.Stdin = strings.NewReader("")
	output, err := cmd.Output()
	if err != nil || string(output) != "serverupdateops-docker-block-v1\tsetup\n" {
		t.Fatalf("expected a diagnostic for incomplete setup, got %q (%v)", output, err)
	}
	if diagnostic := dockerUpdateDiagnostic(string(output)); diagnostic == nil || !strings.Contains(diagnostic.Error(), "prerequisites") {
		t.Fatalf("setup diagnostic was discarded: %v", diagnostic)
	}
	if diagnostic := dockerUpdateDiagnostic("serverupdateops-docker-block-v1\tconfiguration\nunexpected output"); diagnostic != nil {
		t.Fatalf("accepted unrecognized diagnostic output: %v", diagnostic)
	}
}

func TestLargeDockerInventoryCarriesPlatformManifest(t *testing.T) {
	records := strings.Split(dockerFixture(), "\n")
	var output strings.Builder
	output.WriteString(dockerHeader)
	const containers = 42
	manifest := "sha256:" + strings.Repeat("c", 64)
	line := strings.TrimSuffix(records[2], "}") + `,"manifest_digest":"` + manifest + `"}`
	for i := 1; i <= containers; i++ {
		output.WriteString(strings.Replace(line, strings.Repeat("1", 64), fmt.Sprintf("%064x", i), 1))
		output.WriteByte('\n')
	}
	output.WriteString(records[3] + "\nend\n")
	snapshot, err := parseDocker(output.String())
	if err != nil || len(snapshot.Containers) != containers || snapshot.Containers[0].ManifestDigest != manifest {
		t.Fatalf("inventory lost containers or the platform manifest: %d (%v)", len(snapshot.Containers), err)
	}
}

func TestManifestEvidenceCannotFallBackToConfigOnMismatch(t *testing.T) {
	manifest := "sha256:" + strings.Repeat("a", 64)
	other := "sha256:" + strings.Repeat("b", 64)
	image := "registry.example/team/web@" + manifest
	if !MatchesPinnedDockerImage(image, other, manifest, manifest) ||
		!MatchesPinnedDockerImage(image, other, other, "") ||
		MatchesPinnedDockerImage(image, other, other, other) {
		t.Fatal("rollout must require the exact manifest when Docker supplies manifest evidence")
	}
}

func TestAgentDockerInventoryRestoresPrivateComposePaths(t *testing.T) {
	snapshot, err := parseDocker(dockerFixture())
	if err != nil {
		t.Fatal(err)
	}
	id := snapshot.Containers[0].ID
	const directory = "/srv/fixture"
	const file = directory + "/docker-compose.yml"
	encoded, err := json.Marshal(AgentDockerInventory{DockerSnapshot: snapshot,
		ComposePaths: map[string]AgentComposeFiles{id: {Directory: directory, Files: []string{"docker-compose.yml"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var response AgentDockerInventory
	if err := agentwire.Decode(encoded, &response); err != nil {
		t.Fatal(err)
	}
	decoded := response.snapshot()
	if got := decoded.Containers[0]; got.ComposeDirectory != directory || got.ComposeFiles != file {
		t.Fatalf("lost Compose membership: %+v", got)
	}
	public, err := json.Marshal(decoded)
	if err != nil || strings.Contains(string(public), directory) {
		t.Fatalf("Compose paths escaped into public inventory: %v", err)
	}
}

func TestDockerInventoryResolvesRelativeComposeLabels(t *testing.T) {
	const directory = "/srv/nginx"
	for _, tc := range []struct{ label, want string }{
		{"docker-compose.yml", directory + "/docker-compose.yml"},
		{"./docker-compose.yml," + directory + "/overrides/proxy.yml", directory + "/docker-compose.yml," + directory + "/overrides/proxy.yml"},
		{"-", "-"},
		{"../unrelated.yml", "../unrelated.yml"},
		{"nested/../docker-compose.yml", "nested/../docker-compose.yml"},
		{"docker-compose.yml,/srv/unrelated.yml", "docker-compose.yml,/srv/unrelated.yml"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			fixture := strings.Replace(dockerFixture(), `"compose_service":"web"`, fmt.Sprintf(
				`"compose_service":"web","compose_directory":%q,"compose_files":%q`, directory, tc.label), 1)
			snapshot, err := parseDocker(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if got := snapshot.Containers[0].ComposeFiles; got != tc.want {
				t.Fatalf("Compose file label = %q, want %q", got, tc.want)
			}
		})
	}
}

const dockerHeader = "serverupdateops-docker-v1\n" +
	"runtime\t{\"client_version\":\"29.0.0\",\"engine_version\":\"28.0.1\",\"api_version\":\"1.48\",\"os\":\"linux\",\"architecture\":\"amd64\"}\n"

func dockerFixture() string {
	id := strings.Repeat("1", 64)
	image := strings.Repeat("a", 64)
	return dockerHeader +
		"container\t{\"id\":\"" + id + "\",\"name\":\"/fixture-web-1\",\"image_reference\":\"registry.example.invalid/web:stable\",\"image_id\":\"sha256:" + image +
		"\",\"state\":\"running\",\"health\":\"healthy\",\"restart_policy\":\"unless-stopped\",\"compose_project\":\"fixture\",\"compose_service\":\"web\"}\n" +
		"image\t{\"id\":\"sha256:" + image + "\",\"os\":\"linux\",\"architecture\":\"arm64\",\"variant\":\"v8\",\"repo_digests\":[\"registry.example.invalid/web@sha256:" +
		strings.Repeat("b", 64) + "\"]}\nend\n"
}

func TestDockerSnapshot(t *testing.T) {
	result, err := parseDocker(dockerFixture())
	if err != nil || len(result.Containers) != 1 || len(result.Images) != 1 {
		t.Fatalf("snapshot: %+v (%v)", result, err)
	}
	container, image := result.Containers[0], result.Images[0]
	if container.ComposeProject != "fixture" || container.ComposeService != "web" || container.Name != "fixture-web-1" ||
		container.ImageID != image.ID || image.Architecture != "arm64" || image.MetadataStatus != "observed" ||
		len(image.RepoDigests) != 1 || !strings.HasSuffix(image.RepoDigests[0], strings.Repeat("b", 64)) {
		t.Fatalf("lost Compose or image evidence: %+v %+v", container, image)
	}
	empty, err := parseDocker(dockerHeader + "end\n")
	if err != nil || empty.Containers == nil || empty.Images == nil {
		t.Fatalf("unexpected empty inventory: %+v (%v)", empty, err)
	}
	before, _, _ := strings.Cut(dockerFixture(), "image\t")
	missing, err := parseDocker(before + "missing_image\tsha256:" + strings.Repeat("a", 64) + "\nend\n")
	if err != nil || len(missing.Images) != 1 || missing.Images[0].MetadataStatus != "unavailable" {
		t.Fatalf("lost missing image distinction: %+v (%v)", missing, err)
	}
}

func TestDockerRejectsPartialAndUnsafeEvidence(t *testing.T) {
	body := dockerFixture()
	for _, tc := range []struct {
		data string
		err  error
	}{
		{strings.TrimSuffix(body, "end\n"), ErrDockerData},
		{strings.Replace(body, "fixture-web-1", "\\u001b[31m", 1), ErrDockerData},
		{strings.Replace(body, `"compose_project":"fixture"`, `"compose_project":"fixture","env":["SECRET-CANARY"]`, 1), ErrDockerData},
		{strings.Replace(body, "registry.example.invalid/web:stable", "https://user:SECRET-CANARY@registry.example.invalid/web", 1), ErrDockerData},
		{strings.Replace(body, "image\t{", "image\t{\"metadata_status\":\"verified\",", 1), ErrDockerData},
		{strings.Replace(body, `"id":"sha256:`+strings.Repeat("a", 64), `"id":"sha256:`+strings.Repeat("c", 64), 1), ErrDockerData},
		{body + strings.Repeat("a", dockerInventoryBytes), ErrDockerData},
		{"serverupdateops-docker-v1\nno_client\n", ErrDockerClient},
		{"serverupdateops-docker-v1\npermission_denied\n", ErrDockerSocket},
		{"serverupdateops-docker-v1\ndaemon_unavailable\n", ErrDockerDaemon},
		{"serverupdateops-docker-v1\ninventory_limit\n", ErrDockerLimit},
		{dockerHeader + "inventory_incomplete\n", ErrDockerStale},
	} {
		got, err := parseDocker(tc.data)
		if !errors.Is(err, tc.err) || got.Containers != nil || got.Images != nil {
			t.Fatalf("expected %v, got %v with %+v", tc.err, err, got)
		}
	}
}

func FuzzDocker(f *testing.F) {
	f.Add(dockerFixture())
	f.Add(dockerHeader + "end\n")
	f.Fuzz(func(t *testing.T, data string) {
		result, err := parseDocker(data)
		if err == nil && (!validDockerRuntime(result.Runtime) || len(result.Containers) > 40 || len(result.Images) > 40) {
			t.Fatal("invalid Docker evidence escaped parser")
		}
	})
}
