package imageassessment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

const (
	maxDBBytes    int64 = 2 << 30
	maxDBMetadata       = 16 << 10
	maxDBAge            = 48 * time.Hour
	dbClockSkew         = 5 * time.Minute
	scanTimeout         = 8 * time.Minute
)

var (
	ErrDB                 = errors.New("invalid or unsupported Trivy vulnerability database")
	ErrDBStale            = errors.New("Trivy vulnerability database is older than 48 hours")
	ErrDBFuture           = errors.New("Trivy vulnerability database build time is ahead of the local clock")
	ErrDBChanged          = errors.New("Trivy vulnerability database changed during assessment")
	ErrScanner            = errors.New("Trivy could not complete the offline scan")
	ErrScannerUnavailable = errors.New("Trivy executable not found on PATH")
	scannerVersion        = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?$`)
)

type DatabaseEvidence struct {
	SchemaVersion  int       `json:"schema_version"`
	UpdatedAt      time.Time `json:"updated_at"`
	NextUpdate     time.Time `json:"next_update"`
	CheckedAt      time.Time `json:"checked_at"`
	MaxAgeHours    int       `json:"max_age_hours"`
	SHA256         string    `json:"sha256"`
	MetadataSHA256 string    `json:"metadata_sha256"`
}

type ScanReport struct {
	SchemaVersion  int              `json:"schema_version"`
	Image          VerifiedImage    `json:"verified_image"`
	Scanner        string           `json:"scanner"`
	ScannerVersion string           `json:"scanner_version"`
	ScanScope      string           `json:"scan_scope"`
	Database       DatabaseEvidence `json:"database"`
	Evidence       Report           `json:"evidence"`
	CycloneDXJSON  string           `json:"cyclonedx_json"`
}

type trivyMetadata struct {
	Version    int       `json:"Version"`
	UpdatedAt  time.Time `json:"UpdatedAt"`
	NextUpdate time.Time `json:"NextUpdate"`
}

// ScanImage verifies a local OCI image and invokes the trusted Trivy executable
// using only a private, offline scan workspace.
func ScanImage(ctx context.Context, layout, digest, database string) (ScanReport, error) {
	if !imageDigest.MatchString(digest) {
		return ScanReport{}, ErrDigest
	}
	binary, err := exec.LookPath("trivy")
	if err != nil {
		return ScanReport{}, ErrScannerUnavailable
	}
	return scanImage(ctx, layout, digest, database, binary, time.Now)
}

func scanImage(ctx context.Context, layout, digest, database, binary string, clock func() time.Time) (ScanReport, error) {
	binary, err := filepath.Abs(binary)
	if err != nil {
		return ScanReport{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, scanTimeout)
	defer cancel()

	workspace, err := os.MkdirTemp("", "serverupdateops-image-*")
	if err != nil {
		return ScanReport{}, err
	}
	defer os.RemoveAll(workspace)
	cache := filepath.Join(workspace, "cache")
	db, metadata, err := stageDatabase(ctx, database, cache, clock().UTC())
	if err != nil {
		return ScanReport{}, err
	}
	imagePath := filepath.Join(workspace, "image")
	image, err := stageImage(ctx, layout, imagePath, digest)
	if err != nil {
		return ScanReport{}, err
	}
	var version struct {
		Version string `json:"Version"`
	}
	versionJSON, err := runTrivy(ctx, binary, workspace, 16<<10, "--config", "", "--cache-dir", cache, "version", "--format", "json")
	if err != nil {
		return ScanReport{}, err
	}
	if !safeJSON(versionJSON) || json.Unmarshal(versionJSON, &version) != nil || !scannerVersion.MatchString(version.Version) {
		return ScanReport{}, ErrScanner
	}

	if err := metadata.age(clock().UTC()); err != nil {
		return ScanReport{}, err
	}
	raw, err := runTrivy(ctx, binary, workspace, maxDocument,
		"--config", "", "--cache-dir", cache, "--quiet", "image", "--input", imagePath+"@"+digest,
		"--format", "cyclonedx", "--scanners", "vuln", "--pkg-types", "os", "--list-all-pkgs",
		"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--skip-version-check",
		"--disable-telemetry", "--parallel", "2")
	if err != nil {
		return ScanReport{}, err
	}
	observed, err := ReadCycloneDX(bytes.NewReader(raw), "")
	if err != nil {
		return ScanReport{}, err
	}
	if observed.Subject == nil || observed.Subject.Type != "container" {
		return ScanReport{}, ErrScanner
	}
	if err := verifyStagedDatabase(ctx, cache, db); err != nil {
		return ScanReport{}, err
	}
	db.CheckedAt = clock().UTC()
	if err := metadata.age(db.CheckedAt); err != nil {
		return ScanReport{}, err
	}
	observed.DatabaseFreshness = "fresh"
	return ScanReport{
		SchemaVersion: 1, Image: image, Scanner: "trivy", ScannerVersion: version.Version,
		ScanScope: "os_packages", Database: db, Evidence: observed, CycloneDXJSON: string(raw),
	}, nil
}

func stageDatabase(ctx context.Context, source, cache string, now time.Time) (DatabaseEvidence, trivyMetadata, error) {
	var metadata trivyMetadata
	dir, err := openInputDirectory(source)
	if err != nil {
		return DatabaseEvidence{}, metadata, ErrDB
	}
	defer dir.Close()
	raw, err := readInputFile(dir, "metadata.json", maxDBMetadata)
	if err != nil || !safeJSON(raw) || json.Unmarshal(raw, &metadata) != nil {
		return DatabaseEvidence{}, metadata, ErrDB
	}
	if err := metadata.age(now); err != nil {
		return DatabaseEvidence{}, metadata, err
	}
	file, err := openInputChild(dir, "trivy.db", false)
	if err != nil {
		return DatabaseEvidence{}, metadata, ErrDB
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil || before.Size() <= 0 || before.Size() > maxDBBytes {
		return DatabaseEvidence{}, metadata, ErrDB
	}
	target := filepath.Join(cache, "db")
	if err := os.MkdirAll(target, 0700); err != nil {
		return DatabaseEvidence{}, metadata, err
	}
	hash, n, err := copyChecked(ctx, filepath.Join(target, "trivy.db"), file, before.Size())
	if err != nil {
		return DatabaseEvidence{}, metadata, err
	}
	after, err := file.Stat()
	if err != nil || n != before.Size() || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return DatabaseEvidence{}, metadata, ErrDBChanged
	}
	current, err := openInputChild(dir, "trivy.db", false)
	if err != nil {
		return DatabaseEvidence{}, metadata, ErrDBChanged
	}
	currentInfo, err := current.Stat()
	current.Close()
	if err != nil || !os.SameFile(after, currentInfo) {
		return DatabaseEvidence{}, metadata, ErrDBChanged
	}
	again, err := readInputFile(dir, "metadata.json", maxDBMetadata)
	if err != nil || !bytes.Equal(raw, again) {
		return DatabaseEvidence{}, metadata, ErrDBChanged
	}
	if err := os.WriteFile(filepath.Join(target, "metadata.json"), raw, 0600); err != nil {
		return DatabaseEvidence{}, metadata, err
	}
	sum := sha256.Sum256(raw)
	return DatabaseEvidence{metadata.Version, metadata.UpdatedAt, metadata.NextUpdate, now, int(maxDBAge / time.Hour), hash, hex.EncodeToString(sum[:])}, metadata, nil
}

func (m trivyMetadata) age(now time.Time) error {
	switch {
	case m.Version != 2 || m.UpdatedAt.IsZero() || !m.NextUpdate.After(m.UpdatedAt):
		return ErrDB
	case m.UpdatedAt.After(now.Add(dbClockSkew)):
		return ErrDBFuture
	case now.Sub(m.UpdatedAt) >= maxDBAge:
		return ErrDBStale
	default:
		return nil
	}
}

func verifyStagedDatabase(ctx context.Context, cache string, expected DatabaseEvidence) error {
	dir, err := openInputDirectory(filepath.Join(cache, "db"))
	if err != nil {
		return ErrDBChanged
	}
	defer dir.Close()
	raw, err := readInputFile(dir, "metadata.json", maxDBMetadata)
	sum := sha256.Sum256(raw)
	if err != nil || hex.EncodeToString(sum[:]) != expected.MetadataSHA256 {
		return ErrDBChanged
	}
	file, err := openInputChild(dir, "trivy.db", false)
	if err != nil {
		return ErrDBChanged
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(contextReader{ctx, file}, maxDBBytes+1))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || n > maxDBBytes || hex.EncodeToString(hash.Sum(nil)) != expected.SHA256 {
		return ErrDBChanged
	}
	return nil
}

func runTrivy(ctx context.Context, binary, workspace string, limit int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = workspace
	cmd.Env = []string{"LC_ALL=C", "TMPDIR=" + workspace, "XDG_CONFIG_HOME=" + workspace, "XDG_CACHE_HOME=" + workspace}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	output := scannerOutput{limit: limit, cancel: cancel}
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if output.exceeded {
		return nil, ErrDocument
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, ErrScanner
	}
	return output.buffer.Bytes(), nil
}

type scannerOutput struct {
	buffer   bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	exceeded bool
}

func (output *scannerOutput) Write(data []byte) (int, error) {
	if len(data) > output.limit-output.buffer.Len() {
		output.exceeded = true
		output.cancel()
		return 0, ErrDocument
	}
	return output.buffer.Write(data)
}
