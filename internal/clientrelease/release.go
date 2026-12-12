package clientrelease

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const repository = "mfuryto/serverupdateops"
const fingerprint = "2E3BE494FE18481CE6A19D56D818904D7D0C69C3"

//go:embed release-key.asc
var releaseKey []byte

var versionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

var client = &http.Client{
	Timeout: 3 * time.Minute,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil ||
			!slices.Contains([]string{"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}, req.URL.Host) {
			return errors.New("release download redirected to an untrusted address")
		}
		return nil
	},
}

func ValidVersion(version string) bool {
	return versionPattern.MatchString(version)
}

func Latest(ctx context.Context) (string, error) {
	body, err := download(ctx, "https://api.github.com/repos/"+repository+"/releases/latest", 1<<20)
	if err != nil {
		return "", err
	}
	var meta struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(body, &meta) != nil || !ValidVersion(meta.Tag) || meta.Draft || meta.Prerelease {
		return "", errors.New("GitHub did not report a supported stable release")
	}
	return meta.Tag, nil
}

func download(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ServerUpdateOps")
	response, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download release file: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release download returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, errors.New("release file could not be read within its size limit")
	}
	return body, nil
}

// Stage downloads and authenticates the release before extracting any files.
func Stage(ctx context.Context, version, directory string) ([]string, error) {
	if !ValidVersion(version) {
		return nil, errors.New("invalid release version")
	}
	arch := runtime.GOARCH
	if arch == "arm" {
		arch = "armv6"
	}
	if runtime.GOOS != "linux" || !slices.Contains([]string{"amd64", "arm64", "armv6"}, arch) {
		return nil, errors.New("unsupported Linux client architecture")
	}
	base := "https://github.com/" + repository + "/releases/download/" + version + "/"
	for _, name := range []string{"SHA256SUMS", "SHA256SUMS.asc"} {
		data, err := download(ctx, base+name, 16<<10)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
			return nil, err
		}
	}
	if err := verifyManifest(ctx, directory); err != nil {
		return nil, err
	}
	archive := "serverupdateops-" + version + "-linux-" + arch + ".tar.gz"
	manifest, err := os.ReadFile(filepath.Join(directory, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	expected, err := archiveChecksum(string(manifest), archive)
	if err != nil {
		return nil, err
	}
	payload, err := download(ctx, base+archive, 128<<20)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != expected {
		return nil, errors.New("release archive checksum does not match")
	}
	return extract(payload, directory, version, arch)
}

func verifyManifest(ctx context.Context, dir string) error {
	unavailable := errors.New("release signature verification requires gpg and gpgv")
	if _, err := exec.LookPath("gpg"); err != nil {
		return unavailable
	}
	if _, err := exec.LookPath("gpgv"); err != nil {
		return unavailable
	}
	keyring := filepath.Join(dir, "release.gpg")
	cmd := exec.CommandContext(ctx, "gpg", "--no-options", "--batch", "--dearmor", "--output", keyring)
	cmd.Stdin = strings.NewReader(string(releaseKey))
	if err := cmd.Run(); err != nil {
		return errors.New("could not load the bundled release signing key")
	}
	cmd = exec.CommandContext(ctx, "gpgv", "--keyring", keyring, "--status-fd", "1",
		filepath.Join(dir, "SHA256SUMS.asc"), filepath.Join(dir, "SHA256SUMS"))
	output, err := cmd.Output()
	if err == nil {
		for _, line := range strings.Split(string(output), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "[GNUPG:]" && fields[1] == "VALIDSIG" && fields[2] == fingerprint {
				return nil
			}
		}
	}
	return errors.New("release manifest signature could not be verified with the trusted key")
}

func archiveChecksum(manifest, archive string) (string, error) {
	var checksum string
	for _, line := range strings.Split(manifest, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != archive {
			continue
		}
		value, err := hex.DecodeString(fields[0])
		if err != nil || len(value) != sha256.Size || checksum != "" {
			return "", errors.New("release manifest has an invalid archive entry")
		}
		checksum = fields[0]
	}
	if checksum == "" {
		return "", errors.New("release manifest does not cover this architecture")
	}
	return checksum, nil
}

func extract(payload []byte, directory, version, arch string) ([]string, error) {
	zip, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	defer zip.Close()
	reader := tar.NewReader(zip)
	files := []string{"serverupdateops"}
	for _, other := range []string{"amd64", "arm64", "arm"} {
		if other != runtime.GOARCH {
			files = append(files, "serverupdateops-agents/serverupdateops-linux-"+other)
		}
	}
	if err := os.Mkdir(filepath.Join(directory, "serverupdateops-agents"), 0700); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var expanded int64
	for {
		entry, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		expanded += entry.Size
		if expanded > 220<<20 {
			return nil, errors.New("release contents exceed the expected size")
		}
		if !slices.Contains(files, entry.Name) && entry.Name != "BUILD-INFO" {
			continue
		}
		if seen[entry.Name] || entry.Typeflag != tar.TypeReg || entry.Size <= 0 || entry.Size > 48<<20 {
			return nil, errors.New("release contains an invalid required file")
		}
		seen[entry.Name] = true
		if entry.Name == "BUILD-INFO" {
			info, err := io.ReadAll(io.LimitReader(reader, 4096))
			lines := strings.Split(string(info), "\n")
			if err != nil || entry.Size > 4096 || !slices.Contains(lines, "version="+version) ||
				!slices.Contains(lines, "target=linux/"+arch) {
				return nil, errors.New("release build metadata does not match the requested version and architecture")
			}
			continue
		}
		out, err := os.OpenFile(filepath.Join(directory, entry.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(out, reader)
		if err := errors.Join(copyErr, out.Close()); err != nil {
			return nil, err
		}
	}
	if len(seen) != len(files)+1 {
		return nil, errors.New("release archive is missing required client or companion agent files")
	}
	return files, nil
}
