package webui

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/helperbundle"
)

type installerFixture struct {
	*fixtureTransport
	calls       int
	setupChecks int
}

func (f *installerFixture) InspectAPTHelperSetup(_ context.Context, destination, bastion string) (discovery.APTHelperSetup, error) {
	f.checkRoute(destination, bastion)
	f.setupChecks++
	return discovery.APTHelperSetup{Installer: true, TrustKey: true}, nil
}

func TestWebHelperSetupChecksReviewedRouteWithoutMaintenanceCode(t *testing.T) {
	d, probe := newFixture(t)
	d.ctx = t.Context()
	d.maintenanceCode = fixtureMaintenanceCode
	installer := &installerFixture{fixtureTransport: probe}
	d.transport = installer
	target := app.PlanTarget{HostID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}
	report := postUpdate(t, d, "apt-helper-setup", map[string]any{"target": target}, false, http.StatusAccepted)
	if report.Error != "" || installer.setupChecks != 1 || installer.calls != 0 {
		t.Fatalf("setup check did not complete read-only: %+v", report)
	}
	body, err := json.Marshal(report.Result)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Target app.PlanTarget `json:"target"`
		discovery.APTHelperSetup
	}
	if err := json.Unmarshal(body, &result); err != nil || result.Target != target ||
		!result.Installer || !result.TrustKey || result.Helper || result.Policy {
		t.Fatalf("unexpected setup report: %s (%v)", body, err)
	}
	target.Bastion = "changed-jump"
	report = postUpdate(t, d, "apt-helper-setup", map[string]any{"target": target}, false, http.StatusAccepted)
	if report.Error != app.ErrHostEdited.Error() || installer.setupChecks != 1 {
		t.Fatalf("changed route was not rejected: %+v", report)
	}
}

func (f *installerFixture) InstallAPTHelper(_ context.Context, destination, bastion, _ string, b helperbundle.Bundle) (helperbundle.Result, error) {
	f.checkRoute(destination, bastion)
	f.calls++
	return helperbundle.Result{Sequence: b.Sequence, Digest: b.Digest}, nil
}

func TestWebHelperInstallRequiresMaintenanceCodeAndExactReview(t *testing.T) {
	d, probe := newFixture(t)
	d.ctx = t.Context()
	d.maintenanceCode = fixtureMaintenanceCode
	installer := &installerFixture{fixtureTransport: probe}
	d.transport = installer
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := helperbundle.Sign(private, []byte("synthetic"), "amd64", 1)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"host_id": "fixture", "destination": "fixture-target", "bastion": "fixture-jump",
		"confirm": bundle.Digest, "bundle": bundle,
		"host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, code, body string
		status           int
	}{
		{"missing maintenance code", "", string(body), http.StatusForbidden},
		{"wrong confirmation", fixtureMaintenanceCode, strings.Replace(string(body), `"confirm":"`+bundle.Digest, `"confirm":"wrong`, 1), http.StatusBadRequest},
		{"changed route", fixtureMaintenanceCode, strings.Replace(string(body), "fixture-target", "changed-target", 1), http.StatusAccepted},
		{"exact reviewed route", fixtureMaintenanceCode, string(body), http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := authenticatedRequest(http.MethodPost, "/api/maintenance/apt-helper-install", tc.body)
			req.Header.Set("X-ServerUpdateOps-Maintenance", tc.code)
			res := httptest.NewRecorder()
			d.ServeHTTP(res, req)
			if res.Code != tc.status {
				t.Fatalf("unexpected response: %d %s", res.Code, res.Body)
			}
			d.operations.wait()
		})
	}
	if installer.calls != 1 {
		t.Fatalf("installer was called %d times, want one", installer.calls)
	}
}
