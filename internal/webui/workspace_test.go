package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
)

func TestFleetEvidenceFollowsTheRegisteredRoute(t *testing.T) {
	d, probe := newFixture(t)
	request := func(method, path, body string, status int) string {
		t.Helper()
		response := httptest.NewRecorder()
		d.ServeHTTP(response, authenticatedRequest(method, path, body))
		if response.Code != status {
			t.Fatalf("%s returned %d: %s", path, response.Code, response.Body)
		}
		return response.Body.String()
	}
	request(http.MethodPost, "/api/assessment", `{"host_id":"fixture"}`, http.StatusOK)
	saved := request(http.MethodGet, "/api/fleet", "", http.StatusOK)
	if !strings.Contains(saved, `"checked_at"`) || !strings.Contains(saved, `"distribution":"debian"`) || strings.Contains(saved, "fixture-target") || probe.calls != 2 {
		t.Fatalf("fleet evidence is incomplete or exposes the route: %s (calls %d)", saved, probe.calls)
	}
	request(http.MethodPost, "/api/inventory/hosts/edit",
		`{"before":{"id":"fixture","destination":"fixture-target","bastion":"fixture-jump"},"after":{"id":"fixture","destination":"edited-target"}}`, http.StatusOK)
	revised := request(http.MethodGet, "/api/fleet", "", http.StatusOK)
	if strings.Contains(revised, `"checked_at"`) || !strings.Contains(revised, `"host_id":"fixture"`) {
		t.Fatalf("evidence leaked across an edited route: %s", revised)
	}
}

func TestScheduledFleetChecksOnlyRunAfterAdmission(t *testing.T) {
	d, probe := newFixture(t)
	post := func(origin, body string, expected int) {
		t.Helper()
		req := authenticatedRequest(http.MethodPost, "/api/fleet/schedule", body)
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		if w.Code != expected {
			t.Fatalf("schedule status = %d: %s", w.Code, w.Body)
		}
	}
	post("", `{"minutes":60}`, http.StatusForbidden)
	post("http://"+testAddress, `{"minutes":1}`, http.StatusBadRequest)
	post("http://"+testAddress, `{"minutes":60}`, http.StatusOK)
	now := time.Now().UTC()
	d.runScheduledFleetCheck(t.Context(), now)
	if probe.calls != 0 {
		t.Fatal("schedule ran before its interval elapsed")
	}
	d.runScheduledFleetCheck(t.Context(), now.Add(2*time.Hour))
	d.runScheduledFleetCheck(t.Context(), now.Add(2*time.Hour))
	if probe.calls != 2 {
		t.Fatalf("wanted one read-only assessment; got %d remote calls", probe.calls)
	}
	post("http://"+testAddress, `{"minutes":0}`, http.StatusOK)
	d.runScheduledFleetCheck(t.Context(), now.Add(4*time.Hour))
	if probe.calls != 2 {
		t.Fatal("disabled schedule ran an assessment")
	}
}

type fixtureAPTStatus struct {
	id    string
	reply agentwire.Response
	err   error
}

func (f *fixtureAPTStatus) JobStatus(_ context.Context, id string) (agentwire.Response, error) {
	f.id = id
	return f.reply, f.err
}

func TestActivityRecoversTheExactAPTRequestWithoutDispatch(t *testing.T) {
	d, _ := newFixture(t)
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	pending := aptAgentReport{Target: host.PlanTarget(), Pending: true,
		RequestID: strings.Repeat("a", 64), Finished: time.Now().UTC()}
	if err := d.saveAPTAgentReport(&pending, false); err != nil {
		t.Fatal(err)
	}
	reopened := &dashboard{app: d.app}
	current, err := reopened.readActivity()
	if err != nil || len(current.Entries) != 1 || current.Entries[0].State != "unknown" {
		t.Fatalf("the unresolved request was lost after reopening: %+v (%v)", current, err)
	}
	other := pending
	other.RequestID = strings.Repeat("b", 64)
	if err := reopened.saveAPTAgentReport(&other, false); !errors.Is(err, errAPTAgentPending) {
		t.Fatalf("replaced the unresolved request: %v", err)
	}
	status := &fixtureAPTStatus{reply: agentwire.Response{State: "running"}}
	if result, err := reopened.recoverAgentAPT(t.Context(), &pending, status); err != nil || result.State != "running" || status.id != pending.RequestID {
		t.Fatalf("could not resume the exact pending request: %+v (%v)", result, err)
	}
	status.reply = agentwire.Response{State: "ok",
		Data: json.RawMessage(`{"state":"verified","packages":[{"package":"fixture","before":"1","after":"2"}]}`)}
	if _, err := reopened.recoverAgentAPT(t.Context(), &pending, status); err != nil {
		t.Fatal(err)
	}
	current, err = reopened.readActivity()
	if err != nil || len(current.Entries) != 1 || current.Entries[0].State != "verified" {
		t.Fatalf("verified receipt was not recovered: %+v (%v)", current, err)
	}
}
