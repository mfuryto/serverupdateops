package webui

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/helperbundle"
)

type installerFixture struct {
	*fixtureTransport
	calls int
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
