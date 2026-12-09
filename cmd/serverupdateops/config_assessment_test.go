package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type configurationFixture struct {
	calls int
	test  *testing.T
}

func (f *configurationFixture) InspectLinuxBaseline(_ context.Context, destination, bastion string) (discovery.LinuxBaseline, error) {
	f.calls++
	if destination != "fixture-host" || bastion != "fixture-jump" {
		f.test.Fatalf("unexpected route: %s via %s", destination, bastion)
	}
	return discovery.LinuxBaseline{ProtectedHardlinks: "1", ProtectedSymlinks: "0", DmesgRestrict: "permission_denied"}, nil
}

func TestConfigurationAssessmentCLI(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	a, err := app.FromEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddHost(app.Host{ID: "fixture", Destination: "fixture-host", Bastion: "fixture-jump"}); err != nil {
		t.Fatal(err)
	}
	f := &configurationFixture{test: t}
	var output, diagnostics bytes.Buffer
	if code := runConfigurationAssessment(t.Context(), []string{"--profile", "linux-baseline@2", "fixture"}, &output, &diagnostics, f); code != 1 || f.calls != 0 {
		t.Fatalf("unknown profile reached transport: %d, %d", code, f.calls)
	}
	diagnostics.Reset()
	code := runConfigurationAssessment(t.Context(), []string{"--profile", app.LinuxBaselineProfile, "fixture"}, &output, &diagnostics, f)
	var result app.ConfigurationAssessment
	if code != 0 || json.Unmarshal(output.Bytes(), &result) != nil || diagnostics.Len() != 0 ||
		result.HostID != "fixture" || result.Profile != app.LinuxBaselineProfile || len(result.Checks) != 3 ||
		result.Checks[0].Result != "pass" || result.Checks[1].Result != "fail" ||
		result.Checks[2].Result != "permission_denied" || result.Checks[2].Observed != "" {
		t.Fatalf("unexpected assessment: %+v (%d, %s)", result, code, &diagnostics)
	}
}
