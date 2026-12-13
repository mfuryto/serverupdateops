package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientBranchUpdateRequiresSelectionAndLocalApproval(t *testing.T) {
	d, _ := newFixture(t)
	commit := strings.Repeat("a", 40)
	checks, starts := 0, 0
	d.clientUpdate = &ClientUpdate{
		Status: func() ClientUpdateStatus {
			if starts == 0 {
				return ClientUpdateStatus{}
			}
			return ClientUpdateStatus{State: "installing", Channel: "staging", Version: commit}
		},
		CheckBranch: func(_ context.Context, branch string) (ClientRelease, error) {
			checks++
			return ClientRelease{Channel: branch, Latest: commit, Available: true}, nil
		},
		StartBranch: func(_ context.Context, branch, revision string, batch *ClientAgentBatch) error {
			starts++
			if branch != "staging" || revision != commit || batch != nil {
				t.Fatalf("approved %s at %s", branch, revision)
			}
			return nil
		},
	}
	post := func(body string, origin bool, expected int) {
		t.Helper()
		request := authenticatedRequest(http.MethodPost, "/api/client-update", body)
		if !origin {
			request.Header.Del("Origin")
		}
		response := httptest.NewRecorder()
		d.ServeHTTP(response, request)
		if response.Code != expected {
			t.Fatalf("%s produced %d: %s", body, response.Code, response.Body)
		}
	}
	post(`{"channel":"unknown"}`, true, http.StatusBadRequest)
	post(`{"channel":"staging"}`, true, http.StatusOK)
	approval := `{"channel":"staging","approve_version":"` + commit + `"}`
	post(approval, false, http.StatusForbidden)
	d.running <- struct{}{}
	post(approval, true, http.StatusConflict)
	<-d.running
	post(approval, true, http.StatusOK)
	if checks != 1 || starts != 1 {
		t.Fatalf("checks = %d, starts = %d", checks, starts)
	}
}
