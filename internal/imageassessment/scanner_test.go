package imageassessment

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixtureBlob(t *testing.T, root, mediaType string, data []byte) descriptor {
	t.Helper()
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	writeFixture(t, filepath.Join(root, "blobs", "sha256", digest), data)
	return descriptor{MediaType: mediaType, Digest: "sha256:" + digest, Size: int64(len(data))}
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func fixtureJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureOCI(t *testing.T, distro string, includeOpenSSL bool) (string, descriptor, descriptor, descriptor) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "blobs", "sha256"), 0700); err != nil {
		t.Fatal(err)
	}
	var plain, compressed bytes.Buffer
	w := tar.NewWriter(&plain)
	openssl := "3.0.14-1~deb12u1"
	osRelease := "ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
	if distro == "ubuntu" {
		openssl = "3.0.13-0ubuntu3"
		osRelease = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"
	}
	// Only package metadata is included. The image contains no executables.
	files := map[string]string{
		"etc/os-release":      osRelease,
		"var/lib/dpkg/status": "Package: fixture-lib\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\nDescription: synthetic fixture\n\n",
	}
	if includeOpenSSL {
		files["var/lib/dpkg/status"] += "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: " + openssl + "\nDescription: synthetic package record\n\n"
	}
	if distro == "debian" {
		files["etc/debian_version"] = "12.0\n"
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		data := files[name]
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(plain.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	diffID := sha256.Sum256(plain.Bytes())
	layer := fixtureBlob(t, root, ociGzipLayer, compressed.Bytes())
	config := fixtureBlob(t, root, ociConfig, fixtureJSON(t, map[string]any{
		"os": "linux", "architecture": "amd64", "config": map[string]any{},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + hex.EncodeToString(diffID[:])}},
	}))
	manifest := fixtureBlob(t, root, ociManifest, fixtureJSON(t, imageManifest{SchemaVersion: 2, MediaType: ociManifest, Config: config, Layers: []descriptor{layer}}))
	writeFixture(t, filepath.Join(root, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`))
	writeFixture(t, filepath.Join(root, "index.json"), fixtureJSON(t, ociIndex{2, []descriptor{manifest}}))
	return root, manifest, config, layer
}

func fixtureDB(t *testing.T, now time.Time) string {
	t.Helper()
	dir := t.TempDir()
	writeFixture(t, filepath.Join(dir, "metadata.json"), fixtureJSON(t, trivyMetadata{2, now.Add(-time.Hour), now.Add(time.Hour)}))
	writeFixture(t, filepath.Join(dir, "trivy.db"), []byte("synthetic database"))
	return dir
}

func TestOfflineTrivyInvocation(t *testing.T) {
	now := time.Now().UTC()
	source, manifest, config, _ := fixtureOCI(t, "debian", true)
	db := fixtureDB(t, now)
	bin := filepath.Join(t.TempDir(), "trivy")
	// The subprocess inspects only the staged input. Its command line is
	// checked without contacting a registry or using a real vulnerability DB.
	script := `#!/bin/sh
set -eu
[ -z "${TRIVY_TOKEN:-}" ]
[ "$1" = --config ] && [ -z "$2" ] && [ "$3" = --cache-dir ]
cache=$4
shift 4
[ -f "$cache/db/trivy.db" ]
if [ "$1" = version ]; then
    printf '{"Version":"0.77.0"}\n'
    exit
fi
[ "$1" = --quiet ] && [ "$2" = image ] && [ "$3" = --input ]
image=${4%@*}
[ "${4##*@}" = '` + manifest.Digest + `' ]
[ -f "$image/blobs/sha256/` + strings.TrimPrefix(config.Digest, "sha256:") + `" ]
[ "$image" != '` + source + `' ]
case " $* " in
    *" --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --skip-version-check --disable-telemetry "*) ;;
    *) exit 17 ;;
esac
cat <<'EOF_REPORT'
` + imageFixture + `
EOF_REPORT
`
	if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRIVY_TOKEN", "fixture-secret")
	result, err := scanImage(t.Context(), source, manifest.Digest, db, bin, func() time.Time { return now })
	if err != nil || result.Image.ManifestDigest != manifest.Digest || result.Image.ConfigDigest != config.Digest ||
		result.ScannerVersion != "0.77.0" || result.Evidence.DatabaseFreshness != "fresh" || len(result.Evidence.Findings) != 1 ||
		result.Evidence.DeclaredImageDigest != "" || result.ScanScope != "os_packages" {
		t.Fatalf("unexpected offline assessment: %+v (%v)", result, err)
	}
	raw := sha256.Sum256([]byte(result.CycloneDXJSON))
	if result.Evidence.DocumentSHA256 != hex.EncodeToString(raw[:]) {
		t.Fatal("retained SBOM bytes do not match evidence digest")
	}
	if _, err := scanImage(t.Context(), source, manifest.Digest, db, bin, func() time.Time { return now.Add(72 * time.Hour) }); !errors.Is(err, ErrDBStale) {
		t.Fatalf("expected stale cache error before scanner invocation, got %v", err)
	}
	if _, err := scanImage(t.Context(), source, manifest.Digest, db, bin, func() time.Time { return now.Add(-2 * time.Hour) }); !errors.Is(err, ErrDBFuture) {
		t.Fatalf("expected future cache error, got %v", err)
	}

	mutator := strings.Replace(script, "cat <<'EOF_REPORT'", "printf mutated > \"$cache/db/trivy.db\"\ncat <<'EOF_REPORT'", 1)
	if err := os.WriteFile(bin, []byte(mutator), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := scanImage(t.Context(), source, manifest.Digest, db, bin, func() time.Time { return now }); !errors.Is(err, ErrDBChanged) {
		t.Fatalf("scanner database mutation was accepted: %v", err)
	}
}

func TestOCIStagingRejectsTampering(t *testing.T) {
	for _, mode := range []string{"missing manifest", "digest tampering", "symlink", "diff digest mismatch", "duplicate selection", "external layer"} {
		t.Run(mode, func(t *testing.T) {
			source, manifest, config, layer := fixtureOCI(t, "ubuntu", true)
			blob := filepath.Join(source, "blobs", "sha256", strings.TrimPrefix(layer.Digest, "sha256:"))
			want := ErrImageIntegrity
			switch mode {
			case "missing manifest":
				manifest.Digest = "sha256:" + strings.Repeat("e", 64)
				want = ErrManifest
			case "digest tampering":
				raw, err := os.ReadFile(blob)
				if err != nil {
					t.Fatal(err)
				}
				raw[len(raw)-1] ^= 1
				writeFixture(t, blob, raw)
			case "symlink":
				real := blob + ".bak"
				if err := os.Rename(blob, real); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(real, blob); err != nil {
					t.Fatal(err)
				}
			case "diff digest mismatch":
				config = fixtureBlob(t, source, ociConfig, []byte(`{"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":["sha256:`+strings.Repeat("0", 64)+`"]}}`))
				manifest = fixtureBlob(t, source, ociManifest, fixtureJSON(t, imageManifest{SchemaVersion: 2, MediaType: ociManifest, Config: config, Layers: []descriptor{layer}}))
				writeFixture(t, filepath.Join(source, "index.json"), fixtureJSON(t, ociIndex{2, []descriptor{manifest}}))
			case "duplicate selection":
				writeFixture(t, filepath.Join(source, "index.json"), fixtureJSON(t, ociIndex{2, []descriptor{manifest, manifest}}))
				want = ErrManifest
			case "external layer":
				layer.URLs = []string{"https://fixture.invalid/layer"}
				manifest = fixtureBlob(t, source, ociManifest, fixtureJSON(t, imageManifest{SchemaVersion: 2, MediaType: ociManifest, Config: config, Layers: []descriptor{layer}}))
				writeFixture(t, filepath.Join(source, "index.json"), fixtureJSON(t, ociIndex{2, []descriptor{manifest}}))
				want = ErrImage
			}
			if _, err := stageImage(t.Context(), source, t.TempDir(), manifest.Digest); !errors.Is(err, want) {
				t.Fatalf("expected %v, got %v", want, err)
			}
		})
	}
}

func TestRealTrivyOCI(t *testing.T) {
	db := os.Getenv("SERVERUPDATEOPS_TEST_TRIVY_DB")
	if db == "" {
		t.Skip("set SERVERUPDATEOPS_TEST_TRIVY_DB to a fresh, trusted offline database directory")
	}
	for _, distro := range []string{"debian", "ubuntu"} {
		t.Run(distro, func(t *testing.T) {
			dir, manifest, _, _ := fixtureOCI(t, distro, true)
			result, err := ScanImage(context.Background(), dir, manifest.Digest, db)
			if err != nil {
				t.Fatal(err)
			}
			var cataloged bool
			var packageRef string
			for _, component := range result.Evidence.Components {
				if component.Name == "fixture-lib" && component.Version == "1.0-1" {
					cataloged = true
				}
				if component.Name == "openssl" {
					packageRef = component.Ref
				}
			}
			var matched int
			for _, finding := range result.Evidence.Findings {
				if packageRef != "" && finding.ComponentRef == packageRef {
					matched++
				}
			}
			if !cataloged || matched == 0 || result.Image.ManifestDigest != manifest.Digest || result.Database.SHA256 == "" {
				t.Fatalf("missing fixture component or binding: %s", result.CycloneDXJSON)
			}
			t.Logf("Trivy %s cataloged %s fixture and reported %d findings for the synthetic OpenSSL package record in %s", result.ScannerVersion, distro, matched, manifest.Digest)
			compareGrypeFixture(t, dir)
			replacement, newManifest, _, _ := fixtureOCI(t, distro, false)
			reassessment, err := ScanImage(t.Context(), replacement, newManifest.Digest, db)
			if err != nil || reassessment.Image.ManifestDigest == result.Image.ManifestDigest ||
				reassessment.Evidence.DocumentSHA256 == result.Evidence.DocumentSHA256 ||
				len(reassessment.Evidence.Findings) != 0 {
				t.Fatalf("replacement manifest did not yield distinct assessment evidence: %+v (%v)", reassessment.Evidence, err)
			}
		})
	}
}

// This opt-in comparison uses the exact same OCI image tested by Trivy.
func compareGrypeFixture(t *testing.T, layout string) {
	t.Helper()
	dir := os.Getenv("SERVERUPDATEOPS_TEST_ANCHORE_DIR")
	if dir == "" {
		return
	}
	cmd := exec.CommandContext(t.Context(), filepath.Join(dir, "syft"), "scan", "oci-dir:"+layout, "-o", "syft-json")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"LC_ALL=C", "SYFT_CHECK_FOR_APP_UPDATE=false"}
	sbom, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Artifacts []struct {
			Name string
		}
	}
	if err := json.Unmarshal(sbom, &inventory); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(inventory.Artifacts, func(pkg struct{ Name string }) bool { return pkg.Name == "fixture-lib" }) {
		t.Fatal("Syft did not catalog the synthetic package")
	}
	work := t.TempDir()
	sbomPath := filepath.Join(work, "fixture.syft.json")
	writeFixture(t, sbomPath, sbom)
	cmd = exec.CommandContext(t.Context(), filepath.Join(dir, "grype"), "sbom:"+sbomPath, "-o", "json")
	cmd.Dir = work
	cmd.Env = []string{"LC_ALL=C", "GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_AUTO_UPDATE=false", "GRYPE_DB_CACHE_DIR=" + filepath.Join(dir, "db")}
	raw, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Logf("%s", exit.Stderr)
		}
		t.Fatal(err)
	}
	var report struct {
		Matches []struct {
			Artifact struct{ Name string }
		}
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, match := range report.Matches {
		if match.Artifact.Name == "openssl" {
			count++
		}
	}
	if count == 0 {
		t.Fatal("Grype found no vulnerabilities for the synthetic OpenSSL package record")
	}
	t.Logf("Syft cataloged the same fixture and Grype reported %d findings for its synthetic OpenSSL package record", count)
}

func TestScannerOutputLimit(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "trivy")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nprintf '1234567890'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := runTrivy(t.Context(), binary, dir, 5); !errors.Is(err, ErrDocument) {
		t.Fatalf("scanner output exceeded the cap: %v", err)
	}
}
