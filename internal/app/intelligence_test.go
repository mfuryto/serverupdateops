package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
)

const fixtureAdvisory = `{"id":"FIXTURE-001","source_package":"fixture","status":"fixed","fixed_version":"1:2.0-1","severity":"high"}`
const fixturePayload = `{"schema_version":1,"advisories":[` + fixtureAdvisory + `]}`

func signedFixture(t *testing.T, m intelligence.Manifest, payload string, key ed25519.PrivateKey) []byte {
	t.Helper()
	if m.PayloadSHA256 == "" {
		m.PayloadSHA256 = intelligence.Fingerprint([]byte(payload))
	}
	manifest, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	raw, err := json.Marshal(intelligence.Envelope{
		Manifest: encode(manifest), Payload: encode([]byte(payload)), Signature: encode(ed25519.Sign(key, manifest)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIntelligenceActivation(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	// Fixed fixture keys provide reproducible signatures. They are test data.
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	publicKey := key.Public().(ed25519.PublicKey)
	encodedKey := base64.StdEncoding.EncodeToString(publicKey)
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	now := time.Now().UTC()
	initial := intelligence.Manifest{
		SchemaVersion: 1, Feed: "fixture-debian", Sequence: 1, Distribution: "debian", Release: "fixture",
		Signer: intelligence.Fingerprint(publicKey), GeneratedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	importBundle := func(raw []byte, want error) IntelligenceStatus {
		t.Helper()
		status, err := a.ImportIntelligence(bytes.NewReader(raw))
		if !errors.Is(err, want) {
			t.Fatalf("import error = %v, want %v", err, want)
		}
		return status
	}
	first := signedFixture(t, initial, fixturePayload, key)
	importBundle(first, intelligence.ErrUntrusted)
	for range 2 {
		if err := a.TrustIntelligence(initial.Feed, encodedKey); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.TrustIntelligence(initial.Feed, base64.StdEncoding.EncodeToString(otherKey.Public().(ed25519.PublicKey))); !errors.Is(err, ErrIntelligencePin) {
		t.Fatalf("conflicting key error = %v", err)
	}
	if _, err := a.IntelligenceStatus(initial.Feed); !errors.Is(err, ErrIntelligenceInactive) {
		t.Fatalf("before activation error = %v", err)
	}
	status := importBundle(first, nil)
	if status.AdvisoryCount != 1 || status.Freshness != "fresh" || status.Manifest.Sequence != 1 {
		t.Fatalf("unexpected activation: %+v", status)
	}
	importBundle(first, ErrIntelligenceReplay)

	for _, tc := range []struct {
		name    string
		change  func(*intelligence.Manifest)
		payload string
		key     ed25519.PrivateKey
		want    error
	}{
		{"expired", func(m *intelligence.Manifest) { m.ExpiresAt = now.Add(-time.Minute) }, fixturePayload, key, intelligence.ErrStale},
		{"future", func(m *intelligence.Manifest) { m.GeneratedAt = now.Add(10 * time.Minute) }, fixturePayload, key, intelligence.ErrFuture},
		{"generation rollback", func(m *intelligence.Manifest) { m.GeneratedAt = m.GeneratedAt.Add(-time.Second) }, fixturePayload, key, ErrIntelligenceReplay},
		{"scope change", func(m *intelligence.Manifest) { m.Distribution = "ubuntu" }, fixturePayload, key, ErrIntelligenceScope},
		{"manifest version", func(m *intelligence.Manifest) { m.SchemaVersion++ }, fixturePayload, key, intelligence.ErrVersion},
		{"checksum", func(m *intelligence.Manifest) { m.PayloadSHA256 = intelligence.Fingerprint(nil) }, fixturePayload, key, intelligence.ErrChecksum},
		{"signature", nil, fixturePayload, otherKey, intelligence.ErrSignature},
		{"payload version", nil, `{"schema_version":2,"advisories":[]}`, key, intelligence.ErrVersion},
		{"duplicate advisory", nil, `{"schema_version":1,"advisories":[` + fixtureAdvisory + `,` + fixtureAdvisory + `]}`, key, intelligence.ErrInvalid},
		{"duplicate field", nil, `{"schema_version":1,"schema_version":1,"advisories":[]}`, key, intelligence.ErrInvalid},
		{"missing advisories", nil, `{"schema_version":1}`, key, intelligence.ErrInvalid},
		{"oversize payload", nil, string(bytes.Repeat([]byte(" "), (1<<20)+1)), key, intelligence.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := initial
			next.Sequence++
			if tc.change != nil {
				tc.change(&next)
			}
			importBundle(signedFixture(t, next, tc.payload, tc.key), tc.want)
			current, err := a.IntelligenceStatus(initial.Feed)
			if err != nil || current.Manifest.Sequence != 1 {
				t.Fatalf("last known good snapshot = %+v, %v", current, err)
			}
		})
	}

	next := initial
	next.Sequence = 2
	third := next
	third.Sequence++
	var group sync.WaitGroup
	for _, manifest := range []intelligence.Manifest{next, third} {
		raw := signedFixture(t, manifest, fixturePayload, key)
		group.Go(func() {
			_, err := a.ImportIntelligence(bytes.NewReader(raw))
			if err != nil && !errors.Is(err, ErrIntelligenceReplay) {
				t.Errorf("concurrent import: %v", err)
			}
		})
	}
	group.Wait()
	current, err := a.IntelligenceStatus(initial.Feed)
	if err != nil || current.Manifest.Sequence != 3 {
		t.Fatalf("concurrent activation = %+v, %v", current, err)
	}

	path := filepath.Join(string(a.StateDir), "intelligence-active-"+initial.Feed+".json")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot permissions: %v, %v", info, err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	third.Sequence++
	importBundle(signedFixture(t, third, fixturePayload, key), ErrIntelligenceState)
	if _, err := a.IntelligenceStatus(initial.Feed); !errors.Is(err, ErrIntelligenceState) {
		t.Fatalf("corrupt status error = %v", err)
	}
}

func TestExpiredIntelligenceSnapshotRemainsReadable(t *testing.T) {
	now := time.Now().UTC()
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	manifest := intelligence.Manifest{
		SchemaVersion: 1, Feed: "fixture-ubuntu", Sequence: 5, Distribution: "ubuntu", Release: "fixture",
		Signer: intelligence.Fingerprint(public), GeneratedAt: now.Add(-3 * time.Hour), ExpiresAt: now.Add(-time.Hour),
	}
	if err := a.TrustIntelligence(manifest.Feed, base64.StdEncoding.EncodeToString(public)); err != nil {
		t.Fatal(err)
	}
	stored, err := json.Marshal(intelligenceSnapshot{1, now.Add(-2 * time.Hour), signedFixture(t, manifest, fixturePayload, key)})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.StateDir.WithLock(true, func(tx local.Tx) error {
		return tx.ReplaceLimit("intelligence-active-"+manifest.Feed+".json", stored, local.MaxSnapshotSize)
	}); err != nil {
		t.Fatal(err)
	}
	status, err := a.IntelligenceStatus(manifest.Feed)
	if err != nil || status.Freshness != "stale" || status.Manifest.Sequence != 5 {
		t.Fatalf("expected readable expired snapshot, got %+v, %v", status, err)
	}
	manifest.Sequence--
	manifest.GeneratedAt = now.Add(-time.Minute)
	manifest.ExpiresAt = now.Add(time.Hour)
	if _, err := a.ImportIntelligence(bytes.NewReader(signedFixture(t, manifest, fixturePayload, key))); !errors.Is(err, ErrIntelligenceReplay) {
		t.Fatalf("replay after expiration error = %v", err)
	}
}
