package discovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
)

func TestComposeModelDiagnosticsWithoutDockerDaemon(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("requires jq")
	}
	if err := exec.CommandContext(t.Context(), "docker", "--config", "/proc/self/fd", "compose", "version").Run(); err != nil {
		t.Skip("requires the Docker Compose plugin")
	}
	for _, tc := range []struct {
		name, contents, service, diagnostic string
	}{
		{"valid", "services:\n  app:\n    image: example.invalid/app:stable\n", "app", ""},
		{"invalid project", "services: [\n", "app", "render"},
		{"missing service", "services:\n  app:\n    image: example.invalid/app:stable\n", "other", "service"},
		{"unsupported service", "services:\n  app:\n    image: example.invalid/app:stable\n    build: .\n", "app", "configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "compose.yaml")
			if err := os.WriteFile(file, []byte(tc.contents), 0600); err != nil {
				t.Fatal(err)
			}
			script := strings.Replace(composeTransactionCommand, `[ "$uid" -gt 0 ] || exit 1`, ":", 1)
			script = strings.Replace(script, `lockdir=/tmp/serverupdateops-compose-$uid`, `lockdir="$PWD/.locks"`, 1)
			cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
			input := []string{"model", dir, "fixture", tc.service, strings.Repeat("a", 64), "", "0",
				"", "", "", "", "", "false", "1", file, fmt.Sprintf("%x", sha256.Sum256([]byte(tc.contents)))}
			cmd.Stdin = strings.NewReader(strings.Join(input, "\n") + "\n")
			output, err := cmd.Output()
			if err != nil {
				t.Fatalf("model script: %v", err)
			}
			if tc.diagnostic == "" {
				got, ok := strings.CutPrefix(strings.TrimSuffix(string(output), "\n"), "compose-model-v1\t")
				if !ok || !containerID.MatchString(got) {
					t.Fatalf("expected a model digest, got %q", output)
				}
				return
			}
			want := "serverupdateops-compose-block-v1\t" + tc.diagnostic + "\n"
			if string(output) != want || composeModelDiagnostic(string(output)) == nil {
				t.Fatalf("diagnostic = %q, want %q", output, want)
			}
		})
	}
}

func TestDisposableComposeRollout(t *testing.T) {
	if os.Getenv("SERVERUPDATEOPS_TEST_DISPOSABLE_DOCKER") != "1" {
		t.Skip("requires a disposable Docker runner")
	}
	agent := os.Getenv("SERVERUPDATEOPS_TEST_ROOT_AGENT") == "1"
	if agent {
		if os.Geteuid() != 0 {
			t.Fatal("the agent adapter test requires root on a disposable runner")
		}
		if err := os.MkdirAll(agentwire.State, 0700); err != nil {
			t.Fatal(err)
		}
	} else if os.Geteuid() == 0 {
		t.Fatal("use an unprivileged account with disposable Docker socket access")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()

	dir := t.TempDir()
	// A static synthetic process has no external services or network needs.
	source := `package main
import("os";"time")
func main(){
	if len(os.Args)>1 {
		data,err:=os.ReadFile("/health")
		if err!=nil||string(data)!="healthy"{os.Exit(1)}
		return
	}
	for {time.Sleep(time.Second)}
}`
	sourcePath := filepath.Join(dir, "fixture.go")
	if err := os.WriteFile(sourcePath, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "fixture")
	build := exec.CommandContext(ctx, "go", "build", "-o", program, sourcePath)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("fixture build: %v (%s)", err, out)
	}
	binary, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}

	type object struct {
		media string
		data  []byte
	}
	objects := make(map[string]object)
	add := func(media string, data []byte) string {
		sum := sha256.Sum256(data)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		objects[digest] = object{media, data}
		return digest
	}
	jsonBytes := func(value any) []byte {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	desc := func(id string) map[string]any {
		record := objects[id]
		return map[string]any{"mediaType": record.media, "size": len(record.data), "digest": id}
	}
	image := func(health, label string) (string, string) {
		var plain, data bytes.Buffer
		writer := tar.NewWriter(&plain)
		for _, f := range []struct {
			name  string
			value []byte
		}{{"fixture", binary}, {"health", []byte(health)}, {"version", []byte(label)}} {
			if err := writer.WriteHeader(&tar.Header{Name: f.name, Mode: 0755, Size: int64(len(f.value))}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write(f.value); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		z := gzip.NewWriter(&data)
		if _, err := z.Write(plain.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		layer := add("application/vnd.oci.image.layer.v1.tar+gzip", data.Bytes())
		diff := sha256.Sum256(plain.Bytes())
		config := add("application/vnd.oci.image.config.v1+json", jsonBytes(map[string]any{
			"architecture": "amd64", "os": "linux", "config": map[string]any{"Cmd": []string{"/fixture"}},
			"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(diff[:])}},
		}))
		media := "application/vnd.oci.image.manifest.v1+json"
		manifest := add(media, jsonBytes(map[string]any{"schemaVersion": 2, "mediaType": media, "config": desc(config), "layers": []any{desc(layer)}}))
		return manifest, config
	}
	old, oldConfig := image("healthy", "old")
	bad, badConfig := image("unhealthy", "bad")
	good, goodConfig := image("healthy", "good")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
		if r.URL.Path == "/v2/" {
			return
		}
		record, ok := objects[filepath.Base(r.URL.Path)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", record.media)
		w.Header().Set("Docker-Content-Digest", filepath.Base(r.URL.Path))
		w.Header().Set("Content-Length", fmt.Sprint(len(record.data)))
		if r.Method != "HEAD" {
			_, _ = w.Write(record.data)
		}
	}))
	defer server.Close()
	repo := strings.TrimPrefix(server.URL, "http://") + "/fixture/compose"
	ref := func(digest string) string { return repo + "@" + digest }
	const project = "serverupdateops-compose-ci"
	file := filepath.Join(dir, "compose.yaml")
	compose := fmt.Sprintf(`services:
  web:
    image: %s
    network_mode: none
    healthcheck:
      test: ["CMD", "/fixture", "health"]
      interval: 1s
      timeout: 1s
      retries: 1
  sidecar:
    image: %s
    network_mode: none
`, ref(old), ref(old))
	if err := os.WriteFile(file, []byte(compose), 0600); err != nil {
		t.Fatal(err)
	}
	docker := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "docker", args...)
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v (%s)", args, err, data)
		}
		return strings.TrimSpace(string(data))
	}
	t.Cleanup(func() {
		cmd := exec.Command("docker", "compose", "-p", project, "-f", file, "down")
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Logf("fixture cleanup: %v (%s)", err, data)
		}
	})
	docker("image", "pull", ref(old))
	docker("compose", "-p", project, "-f", file, "up", "--pull", "never", "--wait", "--wait-timeout", "15")
	initial := docker("compose", "-p", project, "-f", file, "ps", "-q", "web")
	sidecar := docker("compose", "-p", project, "-f", file, "ps", "-q", "sidecar")
	sum := sha256.Sum256([]byte(compose))
	request := ComposeTransaction{Files: ComposeFiles{Directory: dir, Files: []ComposeFile{{Path: file, SHA256: hex.EncodeToString(sum[:])}}},
		Project: project, Service: "web", Registration: strings.Repeat("1", 64)}
	call := func(op string) string {
		t.Helper()
		lines := []string{op, dir, project, request.Service, request.Registration, request.ModelSHA256,
			fmt.Sprint(time.Now().Add(time.Minute).Unix()), request.SourceID, request.SourceConfig, request.SourceImage,
			request.Image, request.Config, fmt.Sprint(request.AllowNoHealthcheck), "1", file, request.Files.Files[0].SHA256}
		if agent {
			output, err := LocalAgentDocker().runOnAgent(ctx, composeTransactionCommand, strings.Join(lines, "\n")+"\n", outputLimit)
			if err != nil {
				t.Fatalf("agent Compose operation %s: %v", op, err)
			}
			return output
		}
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", composeTransactionCommand)
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		out, err := cmd.Output()
		if err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				t.Logf("remote transaction diagnostics: %s", exit.Stderr)
			}
			t.Fatalf("remote %s: %v", op, err)
		}
		return string(out)
	}
	request.ModelSHA256 = strings.TrimSpace(strings.TrimPrefix(call("model"), "compose-model-v1\t"))
	if !containerID.MatchString(request.ModelSHA256) {
		t.Fatal("missing rendered model digest")
	}
	initialImageID := docker("container", "inspect", "--format", "{{.Image}}", initial)
	request.SourceID, request.SourceConfig, request.Image, request.Config = initial, initialImageID, ref(bad), badConfig
	failed, err := parseComposeRuntime(call("apply"), "apply")
	if err != nil || failed.Outcome != "failed" || !MatchesPinnedDockerImage(ref(bad), badConfig, failed.Config, failed.Manifest) ||
		failed.Image != ref(bad) || failed.Health != "unhealthy" || failed.ID == initial {
		t.Fatalf("unhealthy candidate not independently observed: %+v, %v", failed, err)
	}
	request.SourceID, request.SourceConfig, request.SourceImage, request.Image, request.Config = failed.ID, badConfig, ref(bad), ref(old), oldConfig
	rolledBack, err := parseComposeRuntime(call("rollback"), "rollback")
	if err != nil || rolledBack.Outcome != "applied" || !MatchesPinnedDockerImage(ref(old), oldConfig, rolledBack.Config, rolledBack.Manifest) ||
		rolledBack.Image != ref(old) || rolledBack.Health != "healthy" {
		t.Fatalf("prior image not restored: %+v, %v", rolledBack, err)
	}
	request.SourceID, request.SourceConfig, request.SourceImage, request.Image, request.Config = rolledBack.ID, rolledBack.Config, "", ref(good), goodConfig
	applied, err := parseComposeRuntime(call("apply"), "apply")
	if err != nil || applied.Outcome != "applied" || !MatchesPinnedDockerImage(ref(good), goodConfig, applied.Config, applied.Manifest) ||
		applied.Image != ref(good) || applied.Health != "healthy" {
		t.Fatalf("healthy candidate not verified: %+v, %v", applied, err)
	}
	if id := docker("compose", "-p", project, "-f", file, "ps", "-q", "sidecar"); id != sidecar {
		t.Fatal("unselected service was replaced")
	}

	request.Service, request.AllowNoHealthcheck = "sidecar", true
	request.ModelSHA256 = strings.TrimSpace(strings.TrimPrefix(call("model"), "compose-model-v1\t"))
	request.SourceID, request.SourceConfig, request.Image, request.Config = sidecar, initialImageID, ref(good), goodConfig
	running, err := parseComposeRuntime(call("apply"), "apply")
	if err != nil || running.Outcome != "applied" || running.ID == sidecar || running.State != "running" ||
		!DockerHealthcheckAbsent(running.Health) || !MatchesPinnedDockerImage(ref(good), goodConfig, running.Config, running.Manifest) {
		t.Fatalf("Compose service without a health check was not verified: %+v, %v", running, err)
	}
	if id := docker("compose", "-p", project, "-f", file, "ps", "-q", "web"); id != applied.ID {
		t.Fatal("updating the service without a health check replaced the other service")
	}

	for _, scenario := range []string{"default bridge", "user-defined bridges", "without health check"} {
		t.Run("standalone Docker "+scenario, func(t *testing.T) {
			const name = "serverupdateops-docker-ci"
			networkNames := "bridge"
			primary := "serverupdateops-ci-primary"
			secondary := "serverupdateops-ci-secondary"
			badPlan, goodPlan := strings.Repeat("2", 64), strings.Repeat("3", 64)

			create := exec.CommandContext(ctx, "curl", "-q", "-fsS", "--noproxy", "*", "--unix-socket", "/var/run/docker.sock",
				"-H", "Content-Type: application/json", "--data-binary", "@-", "http://localhost/containers/create?name="+name)
			containerSpec := map[string]any{
				"Image": ref(old), "Healthcheck": map[string]any{
					"Test": []string{"CMD", "/fixture", "health"}, "Interval": int64(time.Second),
					"Timeout": int64(time.Second), "Retries": 1,
				},
			}
			expectedHealth := "healthy"
			if scenario == "without health check" {
				delete(containerSpec, "Healthcheck")
				expectedHealth = ""
			}
			if scenario == "user-defined bridges" {
				t.Cleanup(func() {
					_ = exec.Command("docker", "network", "rm", "--", primary, secondary).Run()
				})
				docker("network", "create", "--driver", "bridge", primary)
				docker("network", "create", "--driver", "bridge", "--internal", secondary)
				networkNames = primary + "," + secondary
				containerSpec["HostConfig"] = map[string]any{"NetworkMode": primary}
				containerSpec["NetworkingConfig"] = map[string]any{"EndpointsConfig": map[string]any{
					primary:   map[string]any{"Aliases": []string{"serverupdateops-web"}},
					secondary: map[string]any{"Aliases": []string{"serverupdateops-internal"}},
				}}
			}
			t.Cleanup(func() {
				for _, container := range []string{name, "suo-candidate-" + badPlan, "suo-previous-" + goodPlan, "suo-candidate-" + goodPlan} {
					cmd := exec.Command("docker", "container", "rm", "-f", "--", container)
					_ = cmd.Run()
				}
			})
			create.Stdin = bytes.NewReader(jsonBytes(containerSpec))
			if out, err := create.CombinedOutput(); err != nil {
				t.Fatalf("create standalone source: %v (%s)", err, out)
			}
			oldID := docker("container", "start", name)
			oldID = docker("container", "inspect", "--format", "{{.Id}}", oldID)
			oldImageID := docker("container", "inspect", "--format", "{{.Image}}", oldID)
			for expectedHealth != "" && docker("container", "inspect", "--format", "{{.State.Health.Status}}", oldID) != expectedHealth {
				select {
				case <-ctx.Done():
					t.Fatal("standalone source did not become healthy")
				case <-time.After(time.Second):
				}
			}
			dockerCall := func(op, checksum, identity, image, config, networkDigest string) DockerUpdateRuntime {
				t.Helper()
				lines := []string{op, name, oldID, oldImageID, checksum, identity,
					fmt.Sprint(time.Now().Add(90 * time.Second).Unix()), image, config, image, networkDigest}
				var out []byte
				var err error
				if agent {
					var raw string
					raw, err = LocalAgentDocker().runOnAgent(ctx, dockerUpdateCommand, strings.Join(lines, "\n")+"\n", outputLimit)
					out = []byte(raw)
				} else {
					cmd := exec.CommandContext(ctx, "/bin/sh", "-x", "-c", dockerUpdateCommand)
					cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
					out, err = cmd.Output()
				}
				if err != nil {
					if exit, ok := err.(*exec.ExitError); ok {
						t.Logf("synthetic standalone transaction diagnostics: %s", exit.Stderr)
					}
					t.Fatalf("standalone operation %s: %v", op, err)
				}
				const frame = "serverupdateops-docker-update-v1\t"
				raw, ok := strings.CutPrefix(strings.TrimSpace(string(out)), frame)
				var result DockerUpdateRuntime
				if !ok || json.Unmarshal([]byte(raw), &result) != nil || !result.Valid() {
					t.Fatalf("invalid standalone evidence: %s", out)
				}
				return result
			}
			baseline := dockerCall("plan", "", "", "", "", "")
			if baseline.Networks != networkNames || !containerID.MatchString(baseline.NetworkDigest) {
				t.Fatalf("unexpected network evidence: %+v", baseline)
			}
			if expectedHealth != "" {
				restored := dockerCall("apply", baseline.Fingerprint, badPlan, ref(bad), badConfig, baseline.NetworkDigest)
				if restored.Outcome != "restored" || restored.ID != oldID || restored.Health != expectedHealth || restored.NetworkDigest != baseline.NetworkDigest {
					t.Fatalf("unhealthy candidate did not restore the original: %+v", restored)
				}
			}
			updated := dockerCall("apply", baseline.Fingerprint, goodPlan, ref(good), goodConfig, baseline.NetworkDigest)
			if updated.Outcome != "applied" || !MatchesPinnedDockerImage(ref(good), goodConfig, updated.Config, updated.Manifest) || updated.Plan != goodPlan ||
				updated.ID == oldID || updated.Health != expectedHealth || !updated.Retained || updated.NetworkDigest != baseline.NetworkDigest {
				t.Fatalf("wrong standalone replacement: %+v", updated)
			}
			observation := dockerCall("status", "", goodPlan, "", "", "")
			if observation.Outcome != "observed" || observation.ID != updated.ID || observation.Fingerprint != baseline.Fingerprint ||
				!observation.Retained || observation.Health != expectedHealth || observation.NetworkDigest != baseline.NetworkDigest {
				t.Fatalf("standalone verification did not confirm the replacement: %+v", observation)
			}
		})
	}

}
