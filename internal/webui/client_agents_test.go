package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func TestClientAgentApprovalIncludesOnlyReviewedEnrollments(t *testing.T) {
	d, _ := newFixture(t)
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := d.app.HostAgent(host.PlanTarget(), dockerFixtureHostKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.app.MarkHostAgentInstalled(enrollment); err != nil {
		t.Fatal(err)
	}
	if err := d.app.AddHost(app.Host{ID: "other", Destination: "other-target"}); err != nil {
		t.Fatal(err)
	}
	var approved *ClientAgentBatch
	starts := 0
	d.clientUpdate = &ClientUpdate{
		Status: func() ClientUpdateStatus { return ClientUpdateStatus{} },
		Check: func(context.Context) (ClientRelease, error) {
			return ClientRelease{Latest: "v2.0.0", Available: true, SupportsAgentBatch: true}, nil
		},
		Start: func(_ context.Context, _ string, batch *ClientAgentBatch) error {
			starts++
			approved = batch
			return nil
		},
		SaveAgentBatch: func(string, *ClientAgentBatch) error { return nil },
	}
	post := func(body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/client-update", body))
		if w.Code != status {
			t.Fatalf("%s returned %d: %s", body, w.Code, w.Body.String())
		}
		return w
	}
	offer := post(`{"channel":"stable"}`, http.StatusOK)
	var release ClientRelease
	if err := json.Unmarshal(offer.Body.Bytes(), &release); err != nil || release.Agents == nil ||
		!reflect.DeepEqual(release.Agents.Hosts, []string{host.ID}) {
		t.Fatalf("offer = %+v, %v", release, err)
	}
	if strings.Contains(offer.Body.String(), enrollment.Key) {
		t.Fatal("offer leaked the enrollment secret")
	}
	post(`{"channel":"stable","approve_version":"v2.0.0"}`, http.StatusOK)
	if starts != 1 || approved != nil {
		t.Fatal("client-only update unexpectedly approved agents")
	}
	approval := `{"channel":"stable","approve_version":"v2.0.0","approve_agents":"` + release.Agents.Digest + `"}`
	post(approval, http.StatusOK)
	if starts != 2 || approved == nil || approved.State != "pending" || !reflect.DeepEqual(approved.Targets, []app.PlanTarget{host.PlanTarget()}) {
		t.Fatalf("unexpected approval: %+v", approved)
	}
	if err := d.app.DeleteHost(host); err != nil {
		t.Fatal(err)
	}
	if err := d.app.AddHost(host); err != nil {
		t.Fatal(err)
	}
	post(approval, http.StatusConflict)
	if starts != 2 {
		t.Fatal("stale review started a client or agent update")
	}
}

func TestClientAgentBatchRecordsIndependentResultsAndDoesNotReplay(t *testing.T) {
	d := &dashboard{clientUpdate: &ClientUpdate{}}
	state := "pending"
	d.clientUpdate.SaveAgentBatch = func(previous string, batch *ClientAgentBatch) error {
		if state != previous {
			t.Fatalf("status transition from %q; stored %q", previous, state)
		}
		state = batch.State
		return nil
	}
	batch := &ClientAgentBatch{State: state, Targets: []app.PlanTarget{{HostID: "offline"}, {HostID: "updated"}, {HostID: "current"}}}
	var visited []string
	d.processClientAgentBatch(t.Context(), batch, func(ctx context.Context, host app.PlanTarget) (string, error) {
		if _, ok := ctx.Deadline(); !ok || batch.Current != host.HostID {
			t.Fatal("expected a deadline and a recorded dispatch")
		}
		visited = append(visited, host.HostID)
		switch host.HostID {
		case "offline":
			return "", discovery.ErrUnreachable
		default:
			return host.HostID, nil
		}
	})
	if !reflect.DeepEqual(visited, []string{"offline", "updated", "current"}) || state != "completed" || len(batch.Results) != 3 ||
		batch.Results[0].State != "failed" || batch.Results[1].State != "updated" || batch.Results[2].State != "current" {
		t.Fatalf("unexpected results %+v", batch)
	}
	batch.State, batch.Current, state = "running", "updated", "running"
	d.processClientAgentBatch(t.Context(), batch, func(context.Context, app.PlanTarget) (string, error) {
		t.Fatal("an interrupted batch must not dispatch again")
		return "", nil
	})
	if state != "interrupted" || batch.Current != "updated" {
		t.Fatalf("unexpected recovery %+v", batch)
	}
}

func TestClientCanApproveAgentsForItsInstalledRelease(t *testing.T) {
	d, _ := newFixture(t)
	previous := releaseVersion
	releaseVersion = "v1.4.0"
	t.Cleanup(func() { releaseVersion = previous })
	host, err := d.app.Host("fixture")
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := d.app.HostAgent(host.PlanTarget(), dockerFixtureHostKey, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.app.MarkHostAgentInstalled(enrollment); err != nil {
		t.Fatal(err)
	}
	var status ClientUpdateStatus
	d.clientAgentWake = make(chan struct{}, 1)
	d.clientUpdate = &ClientUpdate{
		Status: func() ClientUpdateStatus { return status },
		StartAgentBatch: func(approved ClientUpdateStatus) error {
			status = approved
			return nil
		},
		SaveAgentBatch: func(string, *ClientAgentBatch) error { return nil },
	}
	post := func(body string, origin bool, expected int) *httptest.ResponseRecorder {
		t.Helper()
		r := authenticatedRequest(http.MethodPost, "/api/client-update", body)
		if !origin {
			r.Header.Del("Origin")
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != expected {
			t.Fatalf("expected %d, got %d: %s", expected, w.Code, w.Body.String())
		}
		return w
	}
	review := post(`{"agents_only":true}`, true, http.StatusOK)
	var offer ClientRelease
	if err := json.Unmarshal(review.Body.Bytes(), &offer); err != nil || offer.Latest != "v1.4.0" || offer.Agents == nil {
		t.Fatalf("invalid review %+v: %v", offer, err)
	}
	valid := `{"agents_only":true,"approve_version":"v1.4.0","approve_agents":"` + offer.Agents.Digest + `"}`
	post(valid, false, http.StatusForbidden)
	post(strings.Replace(valid, "v1.4.0", "v1.4.1", 1), true, http.StatusConflict)
	post(strings.Replace(valid, offer.Agents.Digest, "stale-review", 1), true, http.StatusConflict)
	if status.AgentBatch != nil || len(d.clientAgentWake) != 0 {
		t.Fatal("review or stale approval scheduled a host update")
	}
	post(valid, true, http.StatusOK)
	if status.State != "installed" || status.Version != "v1.4.0" || status.AgentBatch == nil ||
		!reflect.DeepEqual(status.AgentBatch.Targets, []app.PlanTarget{host.PlanTarget()}) || len(d.clientAgentWake) != 1 {
		t.Fatalf("invalid queued operation %+v", status)
	}
	post(valid, true, http.StatusConflict)
}
