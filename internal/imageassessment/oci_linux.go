package imageassessment

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const (
	ociManifest                 = "application/vnd.oci.image.manifest.v1+json"
	dockerManifest              = "application/vnd.docker.distribution.manifest.v2+json"
	ociConfig                   = "application/vnd.oci.image.config.v1+json"
	dockerConfig                = "application/vnd.docker.container.image.v1+json"
	ociLayer                    = "application/vnd.oci.image.layer.v1.tar"
	ociGzipLayer                = "application/vnd.oci.image.layer.v1.tar+gzip"
	dockerGzipLayer             = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	maxOCIJSON                  = 2 << 20
	maxLayers                   = 256
	maxImageBytes         int64 = 2 << 30
	maxExpandedImageBytes int64 = 6 << 30
)

var (
	ErrImage          = errors.New("invalid or unsupported OCI image layout")
	ErrManifest       = errors.New("expected platform image manifest is absent or ambiguous in the OCI index")
	ErrImageIntegrity = errors.New("OCI manifest, config, or layer integrity check failed")
	platformToken     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)
)

type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
}

type VerifiedImage struct {
	ManifestDigest string   `json:"manifest_digest"`
	ConfigDigest   string   `json:"config_digest"`
	Platform       Platform `json:"platform"`
	LayerCount     int      `json:"layer_count"`
}

type descriptor struct {
	MediaType string          `json:"mediaType"`
	Digest    string          `json:"digest"`
	Size      int64           `json:"size"`
	URLs      []string        `json:"urls,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Platform  *Platform       `json:"platform,omitempty"`
}

type ociIndex struct {
	SchemaVersion int          `json:"schemaVersion"`
	Manifests     []descriptor `json:"manifests"`
}

type imageManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        descriptor      `json:"config"`
	Layers        []descriptor    `json:"layers"`
	ArtifactType  string          `json:"artifactType"`
	Subject       json.RawMessage `json:"subject,omitempty"`
}

type imageConfig struct {
	Platform
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// stageImage writes a private, single-manifest OCI layout. The scanner never
// reopens the caller's layout or chooses among its tags or platforms.
func stageImage(ctx context.Context, source, destination, expected string) (VerifiedImage, error) {
	if !imageDigest.MatchString(expected) {
		return VerifiedImage{}, ErrDigest
	}
	root, err := openInputDirectory(source)
	if err != nil {
		return VerifiedImage{}, ErrImage
	}
	defer root.Close()
	var layout struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := readInputJSON(root, "oci-layout", &layout); err != nil || layout.Version != "1.0.0" {
		return VerifiedImage{}, ErrImage
	}
	var index ociIndex
	if err := readInputJSON(root, "index.json", &index); err != nil || index.SchemaVersion != 2 {
		return VerifiedImage{}, ErrImage
	}
	var selected descriptor
	for _, entry := range index.Manifests {
		if entry.Digest == expected {
			if selected.Digest != "" {
				return VerifiedImage{}, ErrManifest
			}
			selected = entry
		}
	}
	if selected.Digest == "" || (selected.MediaType != ociManifest && selected.MediaType != dockerManifest) {
		return VerifiedImage{}, ErrManifest
	}
	blobs, err := openInputChild(root, "blobs", true)
	if err != nil {
		return VerifiedImage{}, ErrImage
	}
	defer blobs.Close()
	sha, err := openInputChild(blobs, "sha256", true)
	if err != nil {
		return VerifiedImage{}, ErrImage
	}
	defer sha.Close()

	destBlobs := filepath.Join(destination, "blobs", "sha256")
	if err := os.MkdirAll(destBlobs, 0700); err != nil {
		return VerifiedImage{}, err
	}
	var manifest imageManifest
	err = stageJSONBlob(ctx, sha, destBlobs, selected, &manifest)
	if err != nil {
		return VerifiedImage{}, err
	}
	if manifest.SchemaVersion != 2 || (manifest.MediaType != "" && manifest.MediaType != selected.MediaType) ||
		manifest.ArtifactType != "" || len(manifest.Subject) != 0 || manifest.Layers == nil ||
		len(manifest.Layers) > maxLayers || (manifest.Config.MediaType != ociConfig && manifest.Config.MediaType != dockerConfig) {
		return VerifiedImage{}, ErrImage
	}
	var config imageConfig
	if err := stageJSONBlob(ctx, sha, destBlobs, manifest.Config, &config); err != nil {
		return VerifiedImage{}, err
	}
	if config.OS != "linux" || !platformToken.MatchString(config.Architecture) ||
		(config.Variant != "" && !platformToken.MatchString(config.Variant)) || config.RootFS.Type != "layers" ||
		len(config.RootFS.DiffIDs) != len(manifest.Layers) {
		return VerifiedImage{}, ErrImage
	}
	if p := selected.Platform; p != nil && (p.OS != config.OS || p.Architecture != config.Architecture ||
		(p.Variant != "" && config.Variant != "" && p.Variant != config.Variant)) {
		return VerifiedImage{}, ErrImageIntegrity
	}
	budget, expanded := maxImageBytes, maxExpandedImageBytes
	for i, layer := range manifest.Layers {
		if !validDescriptor(layer, budget) || !imageDigest.MatchString(config.RootFS.DiffIDs[i]) {
			return VerifiedImage{}, ErrImage
		}
		switch layer.MediaType {
		case ociLayer, ociGzipLayer, dockerGzipLayer:
		default:
			return VerifiedImage{}, ErrImage
		}
		name, err := stageBlob(ctx, sha, destBlobs, layer)
		if err != nil {
			return VerifiedImage{}, err
		}
		n, err := verifyDiffID(ctx, name, layer.MediaType, config.RootFS.DiffIDs[i], expanded)
		if err != nil {
			return VerifiedImage{}, err
		}
		budget -= layer.Size
		expanded -= n
	}
	clean := descriptor{MediaType: selected.MediaType, Digest: selected.Digest, Size: selected.Size, Platform: &config.Platform}
	indexData, err := json.Marshal(ociIndex{2, []descriptor{clean}})
	if err != nil {
		return VerifiedImage{}, err
	}
	if err := os.WriteFile(filepath.Join(destination, "index.json"), indexData, 0600); err != nil {
		return VerifiedImage{}, err
	}
	if err := os.WriteFile(filepath.Join(destination, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0600); err != nil {
		return VerifiedImage{}, err
	}
	return VerifiedImage{expected, manifest.Config.Digest, config.Platform, len(manifest.Layers)}, nil
}

func validDescriptor(entry descriptor, limit int64) bool {
	return imageDigest.MatchString(entry.Digest) && entry.Size > 0 && entry.Size <= limit &&
		len(entry.URLs) == 0 && len(entry.Data) == 0
}

func stageJSONBlob(ctx context.Context, source *os.File, destination string, entry descriptor, output any) error {
	if !validDescriptor(entry, maxOCIJSON) {
		return ErrImage
	}
	name, err := stageBlob(ctx, source, destination, entry)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if !safeJSON(raw) || json.Unmarshal(raw, output) != nil {
		return ErrImage
	}
	return nil
}

func stageBlob(ctx context.Context, source *os.File, destination string, entry descriptor) (string, error) {
	name := strings.TrimPrefix(entry.Digest, "sha256:")
	path := filepath.Join(destination, name)
	// Repeated descriptors are legal across layers. Revalidate their size
	// against the bytes already copied into the private layout.
	info, err := os.Stat(path)
	if err == nil {
		if info.Size() != entry.Size {
			return "", ErrImageIntegrity
		}
		return path, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	file, err := openInputChild(source, name, false)
	if err != nil {
		return "", ErrImageIntegrity
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || info.Size() != entry.Size {
		return "", ErrImageIntegrity
	}
	hash, n, err := copyChecked(ctx, path, file, entry.Size)
	if err != nil {
		return "", err
	}
	if n != entry.Size || hash != name {
		return "", ErrImageIntegrity
	}
	return path, nil
}

func verifyDiffID(ctx context.Context, path, mediaType, expected string, limit int64) (int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	var reader io.Reader = file
	if mediaType != ociLayer {
		gz, err := gzip.NewReader(file)
		if err != nil {
			return 0, ErrImageIntegrity
		}
		defer gz.Close()
		reader = gz
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(contextReader{ctx, reader}, limit+1))
	if err != nil || n > limit || "sha256:"+hex.EncodeToString(hash.Sum(nil)) != expected {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, ErrImageIntegrity
	}
	return n, nil
}

func copyChecked(ctx context.Context, path string, input io.Reader, limit int64) (string, int64, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(contextReader{ctx, input}, limit+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), n, nil
}

type contextReader struct {
	ctx   context.Context
	input io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.input.Read(p)
}

func readInputJSON(dir *os.File, name string, output any) error {
	raw, err := readInputFile(dir, name, maxOCIJSON)
	if err != nil || !safeJSON(raw) || json.Unmarshal(raw, output) != nil {
		return ErrImage
	}
	return nil
}

func readInputFile(dir *os.File, name string, limit int64) ([]byte, error) {
	file, err := openInputChild(dir, name, false)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit || len(bytes.TrimSpace(raw)) == 0 {
		return nil, ErrImage
	}
	return raw, nil
}

func openInputDirectory(path string) (*os.File, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(absolute, "/"), "/") {
		if part == "" {
			continue
		}
		child, err := openInputChild(dir, part, true)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = child
	}
	return dir, nil
}

func openInputChild(dir *os.File, name string, directory bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if directory {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err != nil || (!directory && !info.Mode().IsRegular()) {
		file.Close()
		return nil, ErrImage
	}
	return file, nil
}
