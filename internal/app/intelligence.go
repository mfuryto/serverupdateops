package app

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var (
	ErrIntelligenceReplay   = errors.New("intelligence sequence or generation time would repeat or roll back")
	ErrIntelligenceScope    = errors.New("intelligence feed scope cannot change")
	ErrIntelligencePin      = errors.New("intelligence feed already has a different trusted key")
	ErrIntelligenceState    = errors.New("invalid local intelligence state")
	ErrIntelligenceInactive = errors.New("intelligence feed has no active snapshot")
)

type intelligencePin struct {
	SchemaVersion int    `json:"schema_version"`
	Feed          string `json:"feed"`
	PublicKey     string `json:"public_key"`
}

type intelligenceSnapshot struct {
	SchemaVersion int             `json:"schema_version"`
	ActivatedAt   time.Time       `json:"activated_at"`
	Bundle        json.RawMessage `json:"bundle"`
}

type IntelligenceStatus struct {
	Manifest      intelligence.Manifest `json:"manifest"`
	ActivatedAt   time.Time             `json:"activated_at"`
	AdvisoryCount int                   `json:"advisory_count"`
	Freshness     string                `json:"freshness"`
}

func (a App) TrustIntelligence(feed, encodedKey string) error {
	if !target.ValidLabel(feed) {
		return intelligence.ErrInvalid
	}
	key, err := intelligence.PublicKey(encodedKey)
	if err != nil {
		return err
	}
	name := "intelligence-trust-" + feed + ".json"
	return a.ConfigDir.WithLock(true, func(tx local.Tx) error {
		data, err := tx.Read(name)
		if errors.Is(err, os.ErrNotExist) {
			return write(tx, name, intelligencePin{intelligence.Version, feed, encodedKey})
		}
		if err != nil {
			return err
		}
		existing, err := decodeIntelligencePin(data, feed)
		if err != nil {
			return err
		}
		if !bytes.Equal(key, existing) {
			return ErrIntelligencePin
		}
		return nil
	})
}

func decodeIntelligencePin(data []byte, feed string) (ed25519.PublicKey, error) {
	var pin intelligencePin
	if json.Unmarshal(data, &pin) != nil || pin.SchemaVersion != intelligence.Version || pin.Feed != feed {
		return nil, ErrIntelligenceState
	}
	canonical, err := json.MarshalIndent(pin, "", "  ")
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return nil, ErrIntelligenceState
	}
	key, err := intelligence.PublicKey(pin.PublicKey)
	if err != nil {
		return nil, ErrIntelligenceState
	}
	return key, nil
}

func (a App) trustedIntelligenceKey(feed string) (ed25519.PublicKey, error) {
	key, err := readDocument(a.ConfigDir, "intelligence-trust-"+feed+".json", func(data []byte) (ed25519.PublicKey, error) {
		return decodeIntelligencePin(data, feed)
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil, intelligence.ErrUntrusted
	}
	return key, err
}

func (a App) ImportIntelligence(input io.Reader) (IntelligenceStatus, error) {
	var result IntelligenceStatus
	raw, err := intelligence.Read(input)
	if err != nil {
		return result, err
	}
	bundle, err := intelligence.Decode(raw)
	if err != nil {
		return result, err
	}
	manifest := bundle.Manifest()
	key, err := a.trustedIntelligenceKey(manifest.Feed)
	if err != nil {
		return result, err
	}
	if err := bundle.Verify(key); err != nil {
		return result, err
	}

	name := "intelligence-active-" + manifest.Feed + ".json"
	err = a.StateDir.WithLock(true, func(tx local.Tx) error {
		current, err := readIntelligenceSnapshot(tx, name, manifest.Feed, key, nil)
		if err == nil {
			if current.Manifest.Distribution != manifest.Distribution || current.Manifest.Release != manifest.Release {
				return ErrIntelligenceScope
			}
			if manifest.Sequence <= current.Manifest.Sequence || manifest.GeneratedAt.Before(current.Manifest.GeneratedAt) {
				return ErrIntelligenceReplay
			}
		} else if !errors.Is(err, ErrIntelligenceInactive) {
			return err
		}

		now := time.Now().UTC()
		if now.Before(current.ActivatedAt) {
			return ErrIntelligenceReplay
		}
		if err := manifest.Freshness(now); err != nil {
			return err
		}
		data, err := json.Marshal(intelligenceSnapshot{intelligence.Version, now, raw})
		if err != nil {
			return err
		}
		if err := tx.ReplaceLimit(name, data, local.MaxSnapshotSize); err != nil {
			return err
		}
		result = intelligenceStatus(bundle, now, now)
		return nil
	})
	return result, err
}

func (a App) IntelligenceStatus(feed string) (IntelligenceStatus, error) {
	var result IntelligenceStatus
	if !target.ValidLabel(feed) {
		return result, intelligence.ErrInvalid
	}
	key, err := a.trustedIntelligenceKey(feed)
	if err != nil {
		return result, err
	}
	err = a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		result, err = readIntelligenceSnapshot(tx, "intelligence-active-"+feed+".json", feed, key, nil)
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return result, ErrIntelligenceInactive
	}
	return result, err
}

func readIntelligenceSnapshot(tx local.Tx, name, feed string, key ed25519.PublicKey, advisories *[]intelligence.Advisory) (IntelligenceStatus, error) {
	var snapshot intelligenceSnapshot
	data, err := tx.ReadLimit(name, local.MaxSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return IntelligenceStatus{}, ErrIntelligenceInactive
	}
	if err != nil {
		return IntelligenceStatus{}, err
	}
	if json.Unmarshal(data, &snapshot) != nil || snapshot.SchemaVersion != intelligence.Version || snapshot.ActivatedAt.IsZero() {
		return IntelligenceStatus{}, ErrIntelligenceState
	}
	canonical, err := json.Marshal(snapshot)
	if err != nil || !bytes.Equal(data, canonical) {
		return IntelligenceStatus{}, ErrIntelligenceState
	}
	bundle, err := intelligence.Decode(snapshot.Bundle)
	if err != nil {
		return IntelligenceStatus{}, fmt.Errorf("%w: %v", ErrIntelligenceState, err)
	}
	manifest := bundle.Manifest()
	if manifest.Feed != feed || manifest.Freshness(snapshot.ActivatedAt) != nil {
		return IntelligenceStatus{}, ErrIntelligenceState
	}
	if err := bundle.Verify(key); err != nil {
		return IntelligenceStatus{}, fmt.Errorf("%w: %v", ErrIntelligenceState, err)
	}
	if advisories != nil {
		*advisories = bundle.Advisories()
	}
	return intelligenceStatus(bundle, snapshot.ActivatedAt, time.Now().UTC()), nil
}

func intelligenceStatus(bundle intelligence.Bundle, activatedAt, now time.Time) IntelligenceStatus {
	manifest := bundle.Manifest()
	freshness := "fresh"
	switch manifest.Freshness(now) {
	case intelligence.ErrStale:
		freshness = "stale"
	case intelligence.ErrFuture:
		freshness = "clock_skew"
	}
	if now.Before(activatedAt) {
		freshness = "clock_skew"
	}
	return IntelligenceStatus{manifest, activatedAt, bundle.AdvisoryCount(), freshness}
}
