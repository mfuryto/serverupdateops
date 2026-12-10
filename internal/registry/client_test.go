package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type registryTransportFunc func(*http.Request) (*http.Response, error)

func (f registryTransportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestDockerHubAuthAndConfigRedirect(t *testing.T) {
	platform := Platform{OS: "linux", Architecture: "amd64"}
	config, manifest, desc := fixtureManifest(t, platform, ociManifest)
	for _, cdn := range []string{"production.cloudfront.docker.com", "untrusted.example"} {
		t.Run(cdn, func(t *testing.T) {
			var fetched bool
			client := Client{
				credentials: func(_ context.Context, host string) (credentials, error) {
					if host != "registry-1.docker.io" {
						t.Fatalf("looked up credentials for %s", host)
					}
					return credentials{Username: "fixture", Secret: "synthetic-secret"}, nil
				},
				transport: registryTransportFunc(func(r *http.Request) (*http.Response, error) {
					response := &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}
					switch r.URL.Host {
					case "registry-1.docker.io":
						if r.Header.Get("Authorization") == "" {
							response.StatusCode = 401
							response.Header.Set("WWW-Authenticate", `Bearer realm="https://auth.docker.io/token",service="registry.docker.io"`)
						} else if strings.Contains(r.URL.Path, "/blobs/") {
							response.StatusCode = 307
							response.Header.Set("Location", "https://"+cdn+"/config?signature=synthetic")
						} else {
							response.Header.Set("Content-Type", ociManifest)
							response.Body = io.NopCloser(bytes.NewReader(manifest))
						}
					case "auth.docker.io":
						if _, _, ok := r.BasicAuth(); !ok || r.URL.Query().Get("scope") != "repository:library/fixture:pull" {
							t.Fatal("Docker Hub token request did not use the fixed issuer and repository pull scope")
						}
						response.Body = io.NopCloser(strings.NewReader(`{"token":"SYNTHETIC"}`))
					case "production.cloudfront.docker.com":
						fetched = true
						if r.Header.Get("Authorization") != "" {
							t.Fatal("registry authorization reached the blob CDN")
						}
						response.Body = io.NopCloser(bytes.NewReader(config))
					default:
						t.Fatalf("unexpected request to %s", r.URL.Host)
					}
					return response, nil
				}),
			}
			ref, _ := ParseReference("registry-1.docker.io/library/fixture:latest")
			result, err := client.Resolve(t.Context(), ref, platform)
			if cdn == "production.cloudfront.docker.com" {
				if err != nil || !fetched || result.ManifestDigest != desc.Digest || result.ConfigDigest != digestOf(config) {
					t.Fatalf("Docker Hub metadata was not verified: %+v (%v)", result, err)
				}
			} else if !errors.Is(err, ErrRedirect) || fetched {
				t.Fatalf("accepted an untrusted redirect: %v", err)
			}
		})
	}
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func fixtureManifest(t *testing.T, platform Platform, media string) ([]byte, []byte, descriptor) {
	t.Helper()
	config, err := json.Marshal(platform)
	if err != nil {
		t.Fatal(err)
	}
	configType := ociConfig
	if media == dockerManifest {
		configType = dockerConfig
	}
	doc, err := json.Marshal(manifestDocument{
		SchemaVersion: 2, MediaType: media, Config: descriptor{MediaType: configType, Digest: digestOf(config), Size: int64(len(config))},
		Layers: []descriptor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return config, doc, descriptor{MediaType: media, Digest: digestOf(doc), Size: int64(len(doc)), Platform: platform}
}

func TestPrivateRegistryPlatformResolution(t *testing.T) {
	arm := Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	amd := Platform{OS: "linux", Architecture: "amd64"}
	config, manifest, armDesc := fixtureManifest(t, arm, ociManifest)
	_, _, amdDesc := fixtureManifest(t, amd, dockerManifest)
	index, _ := json.Marshal(manifestDocument{SchemaVersion: 2, MediaType: ociIndex, Manifests: []descriptor{amdDesc, armDesc}})
	const secret = "TEST-SECRET-CANARY"
	var tokenCalls, helperCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokenCalls.Add(1)
			user, password, ok := r.BasicAuth()
			if !ok || user != "reader" || password != secret || r.URL.Query().Get("scope") != "repository:team/image:pull" ||
				r.URL.Query().Get("service") != "registry-fixture" {
				t.Error("token request did not use the exact registry credentials and pull scope")
				http.Error(w, "invalid credentials", 403)
				return
			}
			_, _ = w.Write([]byte(`{"token":"FIXTURE-TOKEN"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer FIXTURE-TOKEN" {
			if r.Header.Get("Authorization") != "" {
				t.Error("sent credentials before the challenge")
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+server.URL+`/token",service="registry-fixture",scope="repository:other/image:pull,push"`)
			w.WriteHeader(401)
			return
		}
		var data []byte
		media := "application/octet-stream"
		switch r.URL.Path {
		case "/v2/team/image/manifests/latest":
			data, media = index, ociIndex
		case "/v2/team/image/manifests/" + armDesc.Digest:
			data, media = manifest, ociManifest
		case "/v2/team/image/blobs/" + digestOf(config):
			data = config
		default:
			t.Errorf("unexpected registry path: %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", media)
		w.Header().Set("Docker-Content-Digest", digestOf(data))
		_, _ = w.Write(data)
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	client := Client{transport: server.Client().Transport, credentials: func(_ context.Context, authority string) (credentials, error) {
		helperCalls.Add(1)
		if authority != host {
			t.Errorf("incorrect credential authority: %s", authority)
		}
		return credentials{Username: "reader", Secret: secret}, nil
	}}
	ref, err := ParseReference(host + "/team/image:latest")
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Resolve(context.Background(), ref, arm)
	if err != nil || got.ManifestDigest != armDesc.Digest || got.ReferenceDigest != digestOf(index) || got.ConfigDigest != digestOf(config) {
		t.Fatalf("resolve: %+v (%v)", got, err)
	}
	data, _ := json.Marshal(got)
	if tokenCalls.Load() != 1 || helperCalls.Load() != 1 || strings.Contains(string(data), secret) ||
		strings.Contains(string(data), "FIXTURE-TOKEN") {
		t.Fatal("credential or token handling escaped the authenticated resolution")
	}
}

func TestRegistryRejectsUnauthorizedOriginsAndRedirects(t *testing.T) {
	var mode atomic.Int32
	var leaked atomic.Bool
	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(true)
		w.WriteHeader(400)
	}))
	defer untrusted.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode.Load() == 1 {
			if r.Header.Get("Authorization") != "" {
				http.Redirect(w, r, untrusted.URL, http.StatusTemporaryRedirect)
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
			w.WriteHeader(401)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+untrusted.URL+`/token",service="registry-fixture"`)
		w.WriteHeader(401)
	}))
	defer server.Close()
	var calls atomic.Int32
	client := Client{transport: server.Client().Transport, credentials: func(context.Context, string) (credentials, error) {
		calls.Add(1)
		return credentials{Username: "reader", Secret: "SECRET-CANARY"}, nil
	}}
	ref, _ := ParseReference(strings.TrimPrefix(server.URL, "https://") + "/team/image:latest")
	platform := Platform{OS: "linux", Architecture: "amd64"}
	if _, err := client.Resolve(context.Background(), ref, platform); !errors.Is(err, ErrTokenOrigin) || calls.Load() != 0 {
		t.Fatalf("unapproved issuer invoked credential provider: %v", err)
	}
	mode.Store(1)
	if _, err := client.Resolve(context.Background(), ref, platform); !errors.Is(err, ErrRedirect) ||
		calls.Load() != 1 || leaked.Load() || strings.Contains(err.Error(), "SECRET-CANARY") {
		t.Fatalf("unsafe redirect handling: %v", err)
	}
}

func TestRegistryIntegrityAndPlatform(t *testing.T) {
	platform := Platform{OS: "linux", Architecture: "amd64"}
	config, manifest, desc := fixtureManifest(t, platform, dockerManifest)
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/blobs/") {
			w.Header().Set("Content-Type", "application/octet-stream")
			if mode.Load() == 2 {
				_, _ = w.Write([]byte("tampered"))
			} else {
				_, _ = w.Write(config)
			}
			return
		}
		w.Header().Set("Content-Type", dockerManifest)
		if mode.Load() == 1 {
			w.Header().Set("Docker-Content-Digest", "sha256:"+strings.Repeat("0", 64))
		}
		_, _ = w.Write(manifest)
	}))
	defer server.Close()
	client := Client{transport: server.Client().Transport}
	ref, _ := ParseReference(strings.TrimPrefix(server.URL, "https://") + "/team/image:stable@" + desc.Digest)
	if got, err := client.Resolve(context.Background(), ref, platform); err != nil || got.ManifestDigest != desc.Digest {
		t.Fatalf("single pinned manifest: %+v (%v)", got, err)
	}
	if _, err := client.Resolve(context.Background(), ref, Platform{OS: "linux", Architecture: "arm64"}); !errors.Is(err, ErrPlatform) {
		t.Fatalf("accepted different config platform: %v", err)
	}
	for _, bad := range []int32{1, 2} {
		mode.Store(bad)
		if _, err := client.Resolve(context.Background(), ref, platform); !errors.Is(err, ErrIntegrity) {
			t.Fatalf("accepted incorrect digest: %v", err)
		}
	}
	other := desc
	other.Digest = "sha256:" + strings.Repeat("f", 64)
	if _, err := selectPlatform([]descriptor{desc, other}, platform.normalized()); !errors.Is(err, ErrPlatform) {
		t.Fatalf("accepted ambiguous platform: %v", err)
	}
}

func TestDockerCredentialHelperSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DOCKER_CONFIG", dir)
	t.Setenv("PATH", dir)
	config := filepath.Join(dir, "config.json")
	data := `{"credHelpers":{"registry.example:5050":"fixture"},"credsStore":"must-not-run","auths":{"registry.example:5050":{"auth":"IGNORED"}}}`
	if err := os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n[ \"$1\" = get ] || exit 1\nIFS= read -r target || :\n" +
		"[ \"$target\" = registry.example:5050 ] || exit 1\n" +
		"printf '%s' '{\"Username\":\"fixture\",\"Secret\":\"LOCAL-CANARY\"}'\n"
	if err := os.WriteFile(filepath.Join(dir, "docker-credential-fixture"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	got, err := dockerCredentials(context.Background(), "registry.example:5050")
	if err != nil || got.Username != "fixture" || got.Secret != "LOCAL-CANARY" {
		t.Fatal("credential helper for the exact authority was not used")
	}
	if err := os.Chmod(config, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := dockerCredentials(context.Background(), "registry.example:5050"); !errors.Is(err, ErrAuth) {
		t.Fatal("accepted writable credential configuration")
	}
}
