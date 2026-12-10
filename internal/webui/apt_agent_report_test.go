package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type aptAgentReportFixture struct {
	receipt json.RawMessage
	updates []discovery.APTUpdate
	calls   []string
	err     error
}

func (f *aptAgentReportFixture) Call(_ context.Context, action string, _ any, out any) error {
	f.calls = append(f.calls, action)
	*out.(*json.RawMessage) = f.receipt
	return f.err
}

func (f *aptAgentReportFixture) ListAPTUpdates(_ context.Context, destination, bastion string) (discovery.APTUpdatesSnapshot, error) {
	f.calls = append(f.calls, destination+" via "+bastion)
	return discovery.APTUpdatesSnapshot{Updates: f.updates}, nil
}

func TestAgentAPTRefreshesCandidatesAndKeepsLastVerifiedInstallation(t *testing.T) {
	d, _ := newFixture(t)
	target := app.PlanTarget{HostID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}
	client := &aptAgentReportFixture{
		receipt: json.RawMessage(`{"state":"verified","packages":[{"package":"example","before":"1.0","after":"1.1"}]}`),
		updates: []discovery.APTUpdate{},
	}
	installed, err := d.runAgentAPT(t.Context(), target, client, "apt-upgrade")
	if err != nil || installed.LastVerified == nil || installed.Finished.IsZero() || installed.Updates == nil ||
		len(installed.Updates.Updates) != 0 || !reflect.DeepEqual(client.calls, []string{"apt-upgrade", "fixture-target via fixture-jump"}) {
		t.Fatalf("expected verified package and a fresh candidate list: %+v, %v, %v", installed, err, client.calls)
	}
	client.receipt = json.RawMessage(`{"state":"current"}`)
	client.updates = []discovery.APTUpdate{{Package: "example-two", Architecture: "amd64", Installed: "1.0", Candidate: "2.0"}}
	unchanged, err := d.runAgentAPT(t.Context(), target, client, "apt-upgrade")
	if err != nil || unchanged.Updates == nil || len(unchanged.Updates.Updates) != 1 || unchanged.LastVerified == nil ||
		!unchanged.LastVerified.At.Equal(installed.Finished) || !reflect.DeepEqual(unchanged.LastVerified.Receipt, installed.Receipt) {
		t.Fatalf("no-op upgrade lost verification or failed to show remaining candidates: %+v (%v)", unchanged, err)
	}
	client.err = discovery.AgentError{Detail: "APT rejected the upgrade."}
	failed, err := d.runAgentAPT(t.Context(), target, client, "apt-upgrade")
	if err == nil || failed.Error != client.err.Error() || failed.LastVerified == nil || !failed.LastVerified.At.Equal(installed.Finished) {
		t.Fatalf("failed upgrade hid the failure or discarded the last verification: %+v (%v)", failed, err)
	}
	raw, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/maintenance/agent-apt-report", string(raw)))
	var restored aptAgentReport
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &restored) != nil ||
		restored.LastVerified == nil || !restored.LastVerified.At.Equal(installed.Finished) || restored.Error != failed.Error {
		t.Fatalf("could not reload APT update evidence: %d %s", w.Code, w.Body)
	}
}
