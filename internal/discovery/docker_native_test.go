package discovery

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestDisposableDockerInventory(t *testing.T) {
	if os.Getenv("SERVERUPDATEOPS_TEST_DISPOSABLE_DOCKER") != "1" {
		t.Skip("requires a disposable Linux Docker runner")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run the Docker fixture as an unprivileged user with Unix socket access")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	run := func(input *bytes.Reader, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "docker", append([]string{"--host", "unix:///var/run/docker.sock"}, args...)...)
		if input != nil {
			cmd.Stdin = input
		}
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Docker fixture %v: %v\n%s", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "fixture", Mode: 0600}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	image := run(bytes.NewReader(archive.Bytes()), "image", "import", "-")
	defer run(nil, "image", "rm", image)
	container := run(nil, "container", "create", "--pull", "never",
		"--label", "com.docker.compose.project=synthetic", "--label", "com.docker.compose.service=web",
		"--label", "com.docker.compose.project.working_dir=/srv/synthetic",
		"--label", "com.docker.compose.project.config_files=/srv/synthetic/compose.yml",
		"--env", "FIXTURE_PASSWORD=SECRET-CANARY", image, "/fixture")
	defer run(nil, "container", "rm", container)
	probe := exec.CommandContext(ctx, "/bin/sh", "-c", dockerCommand)
	var diagnostics bytes.Buffer
	probe.Stderr = &diagnostics
	data, err := probe.Output()
	if err != nil {
		t.Fatalf("native probe failed: %v (%s)", err, &diagnostics)
	}
	if bytes.Contains(data, []byte("SECRET-CANARY")) {
		t.Fatal("probe transmitted a container environment variable")
	}
	snapshot, err := parseDocker(string(data))
	if err != nil {
		t.Fatalf("native probe did not produce a snapshot: %v (%s)", err, &diagnostics)
	}
	for _, entry := range snapshot.Containers {
		if entry.ID == container && entry.ComposeProject == "synthetic" && entry.ComposeService == "web" &&
			entry.ImageID == image && entry.State == "created" && entry.ComposeDirectory == "/srv/synthetic" &&
			entry.ComposeFiles == "/srv/synthetic/compose.yml" {
			for _, observed := range snapshot.Images {
				if observed.ID == image && observed.OS == "linux" && observed.MetadataStatus == "observed" {
					return
				}
			}
		}
	}
	t.Fatal("native probe omitted the synthetic container or its local image")
}
