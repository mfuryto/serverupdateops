package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPasswordRequestBoundaries(t *testing.T) {
	d, probe := newFixture(t)
	d.transport = &sshCheckFixture{fixtureTransport: probe}
	const secret = "synthetic-password-canary"
	const valid = `{"host_id":"fixture","destination":"fixture-target","bastion":"fixture-jump","ssh_password":"` + secret + `"}`
	const checkPath = "/api/inventory/ssh-check"
	body := func(item string) string {
		return `{"host_id":"fixture","credentials":[` + item + `]}`
	}
	for _, tc := range []struct {
		name, path, payload string
		origin, authorize   bool
		status              int
	}{
		{"valid", checkPath, body(valid), true, true, http.StatusOK},
		{"cross origin", checkPath, body(valid), false, true, http.StatusForbidden},
		{"access code required", checkPath, body(valid), true, false, http.StatusUnauthorized},
		{"stale route", checkPath, body(strings.Replace(valid, "fixture-jump", "other", 1)), true, true, http.StatusConflict},
		{"duplicate route", checkPath, body(valid + "," + valid), true, true, http.StatusBadRequest},
		{"control character", checkPath, body(strings.Replace(valid, secret, secret+`\n`, 1)), true, true, http.StatusBadRequest},
		{"no sudo for assessment", checkPath, body(strings.Replace(valid, "ssh_password", "sudo_password", 1)), true, true, http.StatusBadRequest},
		{"no credential in inventory", "/api/inventory/hosts", `{"id":"different","destination":"new","credentials":[` + valid + `]}`, true, true, http.StatusBadRequest},
		{"incomplete selected upgrade", "/api/maintenance/agent-apt-upgrade-selected", `{"credentials":[` + valid + `]}`, true, true, http.StatusBadRequest},
		{"override requires selected upgrade", "/api/maintenance/agent-apt-upgrade", `{"approve_phasing_override":true}`, true, true, http.StatusBadRequest},
		{"agent re-enrollment requires reused Host ID", "/api/maintenance/agent-reenroll",
			`{"target":{"host_id":"fixture","destination":"fixture-target"},"confirm":"fixture"}`, true, true, http.StatusBadRequest},
		{"agent re-enrollment requires exact confirmation", "/api/maintenance/agent-reenroll",
			`{"target":{"host_id":"fixture","destination":"fixture-target","registration":"` + strings.Repeat("a", 64) + `"},"confirm":"other"}`, true, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := authenticatedRequest(http.MethodPost, tc.path, tc.payload)
			if !tc.origin {
				r.Header.Set("Origin", "http://127.0.0.1:9001")
			}
			if !tc.authorize {
				r.Header.Del("Authorization")
			}
			r.Header.Set("X-ServerUpdateOps-Passwords", "1")
			w := httptest.NewRecorder()
			d.ServeHTTP(w, r)
			if w.Code != tc.status || strings.Contains(w.Body.String(), secret) {
				t.Fatalf("unexpected status %d, want %d, or response contains a secret", w.Code, tc.status)
			}
		})
	}
}
