package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
)

const vendorMaxAge = 7 * 24 * time.Hour

type VendorIntelligenceStatus struct {
	SchemaVersion      int        `json:"schema_version"`
	Distribution       string     `json:"distribution"`
	Release            string     `json:"release"`
	Source             string     `json:"source"`
	SourceSHA256       string     `json:"source_sha256"`
	FetchedAt          time.Time  `json:"fetched_at"`
	SourceModified     *time.Time `json:"source_modified,omitempty"`
	SkippedDefinitions int        `json:"skipped_definitions,omitempty"`
	AdvisoryCount      int        `json:"advisory_count"`
	Freshness          string     `json:"freshness"`
}

func vendorStatus(snapshot intelligence.VendorSnapshot, now time.Time) VendorIntelligenceStatus {
	var modified *time.Time
	if !snapshot.SourceModified.IsZero() {
		modified = &snapshot.SourceModified
	}
	freshness := "fresh"
	switch {
	case now.Before(snapshot.FetchedAt):
		freshness = "clock_skew"
	case now.Sub(snapshot.FetchedAt) >= vendorMaxAge || (modified != nil && now.Sub(*modified) >= vendorMaxAge):
		freshness = "stale"
	}
	return VendorIntelligenceStatus{
		SchemaVersion: snapshot.SchemaVersion, Distribution: snapshot.Distribution, Release: snapshot.Release,
		Source: snapshot.Source, SourceSHA256: snapshot.SourceSHA256, FetchedAt: snapshot.FetchedAt,
		SourceModified: modified, AdvisoryCount: len(snapshot.Advisories), Freshness: freshness,
		SkippedDefinitions: snapshot.SkippedDefinitions,
	}
}

func (a App) FetchVendorIntelligence(ctx context.Context, distribution, release string) (VendorIntelligenceStatus, error) {
	snapshot, err := intelligence.FetchVendor(ctx, distribution, release)
	if err != nil {
		return VendorIntelligenceStatus{}, err
	}
	return a.activateVendorIntelligence(snapshot)
}

func (a App) activateVendorIntelligence(snapshot intelligence.VendorSnapshot) (VendorIntelligenceStatus, error) {
	if err := snapshot.Validate(); err != nil {
		return VendorIntelligenceStatus{}, err
	}
	result := vendorStatus(snapshot, time.Now().UTC())
	if result.Freshness != "fresh" {
		return VendorIntelligenceStatus{}, intelligence.ErrStale
	}
	data, err := json.Marshal(snapshot)
	if err != nil || len(data) > intelligence.MaxVendorJSON {
		return VendorIntelligenceStatus{}, intelligence.ErrVendor
	}
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, writeErr := writer.Write(data)
	if err := errors.Join(writeErr, writer.Close()); err != nil {
		return VendorIntelligenceStatus{}, err
	}

	err = a.StateDir.WithLock(true, func(tx local.Tx) error {
		current, err := readVendorIntelligence(tx, snapshot.Distribution, snapshot.Release)
		if err == nil && (!snapshot.FetchedAt.After(current.FetchedAt) ||
			(!current.SourceModified.IsZero() && (snapshot.SourceModified.IsZero() || snapshot.SourceModified.Before(current.SourceModified)))) {
			return ErrIntelligenceReplay
		}
		if err != nil && !errors.Is(err, ErrIntelligenceInactive) {
			return err
		}
		if vendorStatus(snapshot, time.Now().UTC()).Freshness != "fresh" {
			return intelligence.ErrStale
		}
		return tx.ReplaceLimit(vendorSnapshotName(snapshot.Distribution, snapshot.Release), compressed.Bytes(), local.MaxVendorSnapshotSize)
	})
	return result, err
}

func (a App) VendorIntelligenceStatus(distribution, release string) (VendorIntelligenceStatus, error) {
	snapshot, err := a.vendorIntelligence(distribution, release)
	if err != nil {
		return VendorIntelligenceStatus{}, err
	}
	return vendorStatus(snapshot, time.Now().UTC()), nil
}

func (a App) vendorIntelligence(distribution, release string) (intelligence.VendorSnapshot, error) {
	var snapshot intelligence.VendorSnapshot
	if _, err := intelligence.VendorSource(distribution, release); err != nil {
		return snapshot, err
	}
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		snapshot, err = readVendorIntelligence(tx, distribution, release)
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, ErrIntelligenceInactive
	}
	return snapshot, err
}

func vendorSnapshotName(distribution, release string) string {
	return "intelligence-vendor-" + distribution + "-" + release + ".json.gz"
}

func readVendorIntelligence(tx local.Tx, distribution, release string) (intelligence.VendorSnapshot, error) {
	var snapshot intelligence.VendorSnapshot
	raw, err := tx.ReadLimit(vendorSnapshotName(distribution, release), local.MaxVendorSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, ErrIntelligenceInactive
	}
	if err != nil {
		return snapshot, err
	}
	input := bytes.NewReader(raw)
	reader, err := gzip.NewReader(input)
	if err != nil {
		return snapshot, ErrIntelligenceState
	}
	defer reader.Close()
	reader.Multistream(false)
	data, err := io.ReadAll(io.LimitReader(reader, intelligence.MaxVendorJSON+1))
	if err != nil || len(data) > intelligence.MaxVendorJSON || input.Len() != 0 {
		return snapshot, ErrIntelligenceState
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF ||
		snapshot.Validate() != nil || snapshot.Distribution != distribution || snapshot.Release != release {
		return snapshot, ErrIntelligenceState
	}
	return snapshot, nil
}
