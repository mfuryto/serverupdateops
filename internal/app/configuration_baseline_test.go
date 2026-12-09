package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

type configurationObserver func(context.Context, string, string) (discovery.LinuxBaseline, error)

func (f configurationObserver) InspectLinuxBaseline(ctx context.Context, destination, bastion string) (discovery.LinuxBaseline, error) {
	return f(ctx, destination, bastion)
}

func TestConfigurationBaselineLifecycle(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	if err := a.AddHost(Host{ID: "lab", Destination: "fixture", Bastion: "jump"}); err != nil {
		t.Fatal(err)
	}
	value := discovery.LinuxBaseline{ProtectedHardlinks: "0", ProtectedSymlinks: "missing", DmesgRestrict: "0"}
	probe := configurationObserver(func(_ context.Context, destination, bastion string) (discovery.LinuxBaseline, error) {
		if destination != "fixture" || bastion != "jump" {
			t.Fatal("wrong registered route")
		}
		return value, nil
	})
	ctx := t.Context()
	if _, err := a.CaptureConfigurationBaseline(ctx, "../bad", "lab", LinuxBaselineProfile, probe); !errors.Is(err, ErrBaselineName) {
		t.Fatal(err)
	}
	original, err := a.CaptureConfigurationBaseline(ctx, "before", "lab", LinuxBaselineProfile, probe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CaptureConfigurationBaseline(ctx, "before", "lab", LinuxBaselineProfile, probe); !errors.Is(err, ErrBaselineExists) {
		t.Fatal(err)
	}
	value = discovery.LinuxBaseline{ProtectedHardlinks: "1", ProtectedSymlinks: "1", DmesgRestrict: "0"}
	report, err := a.VerifyConfigurationRemediation(ctx, "before", probe)
	if err != nil || report.Result != "remediation_failed" || len(report.Findings) != 2 ||
		report.Changes[0].Result != "changed" || report.Changes[1].Result != "insufficient_evidence" || report.Changes[2].Result != "unchanged" ||
		report.Findings[0].Result != "verified_remediated" || report.Findings[1].Result != "still_failing" {
		t.Fatalf("unexpected verification: %+v %v", report, err)
	}
	value.DmesgRestrict = "permission_denied"
	report, err = a.VerifyConfigurationRemediation(ctx, "before", probe)
	if err != nil || report.Result != "verification_incomplete" || report.Findings[1].Result != "insufficient_evidence" {
		t.Fatalf("%+v %v", report, err)
	}
	value.DmesgRestrict = "1"
	report, err = a.VerifyConfigurationRemediation(ctx, "before", probe)
	if err != nil || report.Result != "verified_remediated" {
		t.Fatalf("%+v %v", report, err)
	}
	again, err := a.ConfigurationBaseline("before")
	if err != nil || !again.Assessment.ObservedAt.Equal(original.Assessment.ObservedAt) || again.Assessment.Checks[0].Observed != "0" {
		t.Fatalf("%+v %v", again, err)
	}
	if _, err := a.CaptureConfigurationBaseline(ctx, "clean", "lab", LinuxBaselineProfile, probe); err != nil {
		t.Fatal(err)
	}
	report, err = a.VerifyConfigurationRemediation(ctx, "clean", probe)
	if err != nil || report.Result != "no_prior_failures" || len(report.Findings) != 0 {
		t.Fatalf("%+v %v", report, err)
	}

	file := filepath.Join(string(a.StateDir), configurationBaselineFile("before"))
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(string(raw), `"expected": "1"`, `"expected": "2"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ConfigurationBaseline("before"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt check metadata accepted: %v", err)
	}
}
