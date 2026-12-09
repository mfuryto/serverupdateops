package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
)

type packageObserverFunc func(context.Context, string, string) (discovery.PackageInventory, error)

func (observer packageObserverFunc) InstalledPackages(ctx context.Context, destination, bastion string) (discovery.PackageInventory, error) {
	return observer(ctx, destination, bastion)
}

func TestVendorActivationAndAssessment(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	if err := a.AddHost(Host{ID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}); err != nil {
		t.Fatal(err)
	}
	observer := packageObserverFunc(func(_ context.Context, dest, bastion string) (discovery.PackageInventory, error) {
		if dest != "fixture-target" || bastion != "fixture-jump" {
			t.Fatalf("unexpected SSH route: %s via %s", dest, bastion)
		}
		return discovery.PackageInventory{
			Release: discovery.ReleaseSupport{Distribution: "debian", Version: "13", Codename: "trixie"},
			Packages: []discovery.InstalledPackage{
				{Binary: "fixture-bin", Architecture: "amd64", BinaryVersion: "2.0-1+b9", Source: "fixture", SourceVersion: "2.0-1"},
				{Binary: "fixture-bin", Architecture: "i386", BinaryVersion: "2.0-1+b1", Source: "fixture", SourceVersion: "2.0-1+b1"},
				{Binary: "unmatched", Architecture: "all", BinaryVersion: "1.0", Source: "unmatched", SourceVersion: "1.0"},
			},
		}, nil
	})
	result, err := a.AssessIntelligence(t.Context(), "fixture", "", observer)
	if err != nil || result.Coverage != "unavailable" || result.InstalledPackages != 3 {
		t.Fatalf("missing snapshot: %+v (%v)", result, err)
	}
	now := time.Now().UTC()
	snapshot := intelligence.VendorSnapshot{
		SchemaVersion: 1, Distribution: "debian", Release: "trixie", Source: intelligence.DebianURL,
		SourceSHA256: intelligence.Fingerprint([]byte("synthetic vendor fixture")),
		FetchedAt:    now.Add(-time.Minute), SourceModified: now.Add(-time.Hour),
		Advisories: []intelligence.Advisory{{ID: "CVE-2026-0101", SourcePackage: "fixture", Status: "fixed", FixedVersion: "2.0-1+b1", Severity: "high"}},
	}
	if _, err := a.activateVendorIntelligence(snapshot); err != nil {
		t.Fatal(err)
	}
	result, err = a.AssessIntelligence(t.Context(), "fixture", "", observer)
	if err != nil || result.MatchedPackages != 2 || result.Vendor == nil || result.Freshness != "fresh" ||
		len(result.Findings) != 2 || result.Findings[0].Result != "affected" ||
		result.Findings[1].Result != "installed_version_at_or_above_fix" {
		t.Fatalf("unexpected comparison: %+v (%v)", result, err)
	}

	older := snapshot
	older.FetchedAt = now
	older.SourceModified = snapshot.SourceModified.Add(-time.Hour)
	if _, err := a.activateVendorIntelligence(older); !errors.Is(err, ErrIntelligenceReplay) {
		t.Fatalf("source rollback: %v", err)
	}
	stale := snapshot
	stale.FetchedAt = now
	stale.SourceModified = now.Add(-8 * 24 * time.Hour)
	if _, err := a.activateVendorIntelligence(stale); !errors.Is(err, intelligence.ErrStale) {
		t.Fatalf("stale activation: %v", err)
	}
	status, err := a.VendorIntelligenceStatus("debian", "trixie")
	if err != nil || !status.FetchedAt.Equal(snapshot.FetchedAt) {
		t.Fatalf("last good snapshot lost: %+v (%v)", status, err)
	}
	if vendorStatus(stale, now).Freshness != "stale" {
		t.Fatal("old source metadata must remain stale even with a recent fetch")
	}
	path := filepath.Join(string(a.StateDir), vendorSnapshotName("debian", "trixie"))
	if err := os.WriteFile(path, []byte("corrupt fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.VendorIntelligenceStatus("debian", "trixie"); !errors.Is(err, ErrIntelligenceState) {
		t.Fatalf("corrupt vendor snapshot status: %v", err)
	}
	if _, err := a.activateVendorIntelligence(snapshot); !errors.Is(err, ErrIntelligenceState) {
		t.Fatalf("corrupt local state bypassed replay floor: %v", err)
	}
}

func TestUbuntuBinaryMatchingUsesBinaryVersion(t *testing.T) {
	pkg := discovery.InstalledPackage{Binary: "fixture-bin", Architecture: "amd64", BinaryVersion: "2.0-1+b1", Source: "fixture", SourceVersion: "2.0-1"}
	entries := []intelligence.Advisory{{ID: "CVE-2026-0101", BinaryPackage: "fixture-bin", Status: "fixed", FixedVersion: "2.0-1+b1", Severity: "high"}}
	result, err := matchPackages(t.Context(), IntelligenceAssessment{}, []discovery.InstalledPackage{pkg}, entries)
	if err != nil || len(result.Findings) != 1 || result.Findings[0].Result != "installed_version_at_or_above_fix" {
		t.Fatalf("expected OVAL binary comparison: %+v (%v)", result, err)
	}
}
