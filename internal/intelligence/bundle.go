// Package intelligence validates signed, normalized advisory snapshots.
package intelligence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/mfuryto/serverupdateops/internal/target"
)

const (
	Version       = 1
	MaxBundle     = 1536 << 10
	maxPayload    = 1 << 20
	maxManifest   = 4 << 10
	maxAdvisories = 8192
	clockSkew     = 5 * time.Minute
)

var (
	ErrInvalid   = errors.New("invalid intelligence bundle or advisory schema")
	ErrVersion   = errors.New("unsupported intelligence schema version")
	ErrUntrusted = errors.New("intelligence feed has no matching trusted signer")
	ErrSignature = errors.New("invalid intelligence manifest signature")
	ErrChecksum  = errors.New("intelligence payload checksum mismatch")
	ErrStale     = errors.New("intelligence bundle has expired")
	ErrFuture    = errors.New("intelligence bundle generation time is in the future")
	digest       = regexp.MustCompile(`^[a-f0-9]{64}$`)
	advisoryID   = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._:+-]{1,79}$`)
	sourceName   = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	debVersion   = regexp.MustCompile(`^[0-9][A-Za-z0-9.:+~-]{0,255}$`)
	releaseName  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,31}$`)
)

type Manifest struct {
	SchemaVersion int       `json:"schema_version"`
	Feed          string    `json:"feed"`
	Sequence      uint64    `json:"sequence"`
	Distribution  string    `json:"distribution"`
	Release       string    `json:"release"`
	Signer        string    `json:"signer_sha256"`
	PayloadSHA256 string    `json:"payload_sha256"`
	GeneratedAt   time.Time `json:"generated_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type Advisory struct {
	ID            string `json:"id"`
	SourcePackage string `json:"source_package,omitempty"`
	BinaryPackage string `json:"binary_package,omitempty"`
	Status        string `json:"status"`
	FixedVersion  string `json:"fixed_version,omitempty"`
	Severity      string `json:"severity"`
}

type Envelope struct {
	Manifest  string `json:"manifest"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type Bundle struct {
	manifest                 Manifest
	advisories               []Advisory
	manifestBytes, signature []byte
	encodedPayload           string
}

func Read(reader io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(reader, MaxBundle+1))
	if err != nil || len(raw) > MaxBundle {
		return nil, ErrInvalid
	}
	return raw, nil
}

func Decode(data []byte) (Bundle, error) {
	var envelope Envelope
	if len(data) > MaxBundle || !decodeObject(data, &envelope, "manifest", "payload", "signature") {
		return Bundle{}, ErrInvalid
	}
	manifestBytes, ok := decodeBase64(envelope.Manifest, maxManifest)
	if !ok {
		return Bundle{}, ErrInvalid
	}
	signature, ok := decodeBase64(envelope.Signature, ed25519.SignatureSize)
	if !ok || len(signature) != ed25519.SignatureSize {
		return Bundle{}, ErrSignature
	}
	var manifest Manifest
	if !decodeObject(manifestBytes, &manifest, "schema_version", "feed", "sequence", "distribution",
		"release", "signer_sha256", "payload_sha256", "generated_at", "expires_at") {
		return Bundle{}, ErrInvalid
	}
	if manifest.SchemaVersion != Version {
		return Bundle{}, ErrVersion
	}
	if !target.ValidLabel(manifest.Feed) || manifest.Sequence == 0 ||
		(manifest.Distribution != "debian" && manifest.Distribution != "ubuntu") ||
		!releaseName.MatchString(manifest.Release) || !digest.MatchString(manifest.Signer) ||
		!digest.MatchString(manifest.PayloadSHA256) || manifest.GeneratedAt.IsZero() ||
		!manifest.ExpiresAt.After(manifest.GeneratedAt) {
		return Bundle{}, ErrInvalid
	}
	return Bundle{manifest: manifest, manifestBytes: manifestBytes, signature: signature, encodedPayload: envelope.Payload}, nil
}

func (b *Bundle) Verify(key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize || Fingerprint(key) != b.manifest.Signer {
		return ErrUntrusted
	}
	if !ed25519.Verify(key, b.manifestBytes, b.signature) {
		return ErrSignature
	}
	payload, ok := decodeBase64(b.encodedPayload, maxPayload)
	if !ok {
		return ErrInvalid
	}
	if Fingerprint(payload) != b.manifest.PayloadSHA256 {
		return ErrChecksum
	}
	advisories, err := validatePayload(payload)
	if err == nil {
		b.advisories = advisories
	}
	return err
}

func (b Bundle) Manifest() Manifest { return b.manifest }

func (b Bundle) AdvisoryCount() int { return len(b.advisories) }

func (b Bundle) Advisories() []Advisory { return slices.Clone(b.advisories) }

func (m Manifest) Freshness(now time.Time) error {
	if m.GeneratedAt.After(now.Add(clockSkew)) {
		return ErrFuture
	}
	if !m.ExpiresAt.After(now) {
		return ErrStale
	}
	return nil
}

func PublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, ok := decodeBase64(encoded, ed25519.PublicKeySize)
	if !ok || len(raw) != ed25519.PublicKeySize {
		return nil, ErrInvalid
	}
	return ed25519.PublicKey(raw), nil
}

func Fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func decodeBase64(encoded string, max int) ([]byte, bool) {
	if encoded == "" || len(encoded) > base64.StdEncoding.EncodedLen(max) {
		return nil, false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return data, err == nil && len(data) <= max && base64.StdEncoding.EncodeToString(data) == encoded
}

func validatePayload(data []byte) ([]Advisory, error) {
	var payload struct {
		SchemaVersion int               `json:"schema_version"`
		Advisories    []json.RawMessage `json:"advisories"`
	}
	if !decodeObject(data, &payload, "schema_version", "advisories") {
		return nil, ErrInvalid
	}
	if payload.SchemaVersion != Version {
		return nil, ErrVersion
	}
	if payload.Advisories == nil || len(payload.Advisories) > maxAdvisories {
		return nil, ErrInvalid
	}
	seen := make(map[[2]string]bool, len(payload.Advisories))
	advisories := make([]Advisory, 0, len(payload.Advisories))
	for _, entry := range payload.Advisories {
		var advisory Advisory
		if !decodeObject(entry, &advisory, "id", "source_package", "status", "fixed_version", "severity") ||
			!validAdvisory(advisory) {
			return nil, ErrInvalid
		}
		key := [2]string{advisory.ID, advisory.SourcePackage}
		if seen[key] {
			return nil, ErrInvalid
		}
		seen[key] = true
		advisories = append(advisories, advisory)
	}
	return advisories, nil
}

func validAdvisory(advisory Advisory) bool {
	return advisoryID.MatchString(advisory.ID) && sourceName.MatchString(advisory.SourcePackage) &&
		slices.Contains([]string{"critical", "high", "medium", "low", "unknown"}, advisory.Severity) &&
		validAdvisoryStatus(advisory)
}

func validAdvisoryStatus(advisory Advisory) bool {
	switch advisory.Status {
	case "fixed":
		return ValidVersion(advisory.FixedVersion)
	case "affected", "not_affected", "unknown":
		return advisory.FixedVersion == ""
	default:
		return false
	}
}

// decodeObject enforces exact field spellings and rejects duplicates, nulls,
// trailing data and unknown fields before decoding into the destination.
func decodeObject(data []byte, dst any, keys ...string) bool {
	if !utf8.Valid(data) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(keys))
	for decoder.More() {
		token, err := decoder.Token()
		field, ok := token.(string)
		if err != nil || !ok || seen[field] || !slices.Contains(keys, field) {
			return false
		}
		seen[field] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil || string(value) == "null" {
			return false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF && json.Unmarshal(data, dst) == nil
}
