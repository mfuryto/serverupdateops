package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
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

func TestAPTDependencyApprovalUsesLatestAdvisoryReceipt(t *testing.T) {
	d, _ := newFixture(t)
	target := app.PlanTarget{HostID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}
	original := agentwire.APTSelection{Package: "fixture-app", Architecture: "amd64", Candidate: "2.0", ArchiveSHA256: "approved-hash"}
	fix := &aptFixIntent{Finding: app.APTFixRequest{Target: target, Package: original.Package, Architecture: original.Architecture}}
	client := &aptAgentReportFixture{
		err: errors.New("dependency review fixture"),
		receipt: json.RawMessage(`{"state":"blocked_scope","scope":{
			"selected":[{"package":"fixture-app","architecture":"amd64","candidate":"2.0"}],
			"additional":[{"package":"fixture-lib","architecture":"amd64","candidate":"2.0"}],
			"new_dependencies":[{"package":"fixture-new","architecture":"all","candidate":"1.0"}]}}`),
	}
	report, _ := d.recordAgentAPTWithVerification(t.Context(), target, client, "apt-upgrade", agentwire.APTUpgradeGroup, nil, []agentwire.APTSelection{original}, fix, nil)
	stored, group, err := d.reviewedAPTGroup(target, report.Finished, true)
	if err != nil || !group.Reviewed || len(group.Selected) != 1 || len(group.Additional) != 1 || len(group.NewDependencies) != 1 ||
		!bindAPTAdvisorySelection(&group, original) || group.Selected[0] != original ||
		stored.FixReview == nil || *stored.FixReview != *fix {
		t.Fatalf("advisory review did not retain the exact dependency group: %+v, %v", group, err)
	}
	if _, _, err := d.reviewedAPTGroup(target, report.Finished.Add(-time.Second), true); !errors.Is(err, errAPTDependencyReview) {
		t.Fatalf("stale approval returned %v", err)
	}
	if _, _, err := d.reviewedAPTGroup(target, report.Finished, false); !errors.Is(err, errAPTDependencyReview) {
		t.Fatalf("advisory receipt was accepted through the ordinary update path: %v", err)
	}
}
