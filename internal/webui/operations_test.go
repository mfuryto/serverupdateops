package webui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const fixtureRepository = "registry.example/team/web"

type updateFixture struct {
	discovery.SSH
	calls   []string
	lost    bool
	runtime discovery.ComposeRuntime
}

func (f *updateFixture) AssessAPT(context.Context, string, string, string) (discovery.APTAssessment, error) {
	trusted, priority := true, 990
	return discovery.APTAssessment{
		Package: "example", LookupArchitecture: "amd64", Installed: "1.0", Candidate: "2.0", Relation: "newer",
		DPKG:              &discovery.DPKGRecord{Architecture: "amd64", Status: "ii ", Version: "1.0"},
		CandidatePriority: &priority, CandidateInCachedIndex: true,
		CandidateSources: []discovery.APTSource{{Origin: "Debian", SecurityPocket: "vendor_security", MetadataStatus: "fresh", APTTrusted: &trusted}},
		Readiness:        discovery.APTReadiness{DPKGAudit: "no_issues_reported"},
	}, nil
}

func (f *updateFixture) SimulateAPTUpgrade(context.Context, string, string, discovery.APTRemoteUpgrade) error {
	return nil
}

func (f *updateFixture) PinHostKey(key string) (discovery.PinnedAPT, error) {
	return f, rolloutwire.ValidateHostKey(key)
}

func (f *updateFixture) RunAPTTransaction(ctx context.Context, host, _ string, req rolloutwire.Request) (rolloutwire.Result, error) {
	f.calls = append(f.calls, req.Operation+":"+host)
	if f.lost && req.Operation == "apply" {
		f.lost = false
		return rolloutwire.Result{}, context.DeadlineExceeded
	}
	return rolloutwire.Result{
		Version: 1, Plan: req.Plan, Status: "verified", PackageInstalled: true,
		ServiceActive: true, NewInvocation: true, DPKGAuditClean: true,
	}, ctx.Err()
}

func (f *updateFixture) InspectComposeFiles(context.Context, string, string, string, []string) (discovery.ComposeFiles, error) {
	return discovery.ComposeFiles{
		Directory: "/srv/lab", Files: []discovery.ComposeFile{{Path: "/srv/lab/compose.yaml", SHA256: strings.Repeat("f", 64)}},
	}, nil
}

func (f *updateFixture) InspectDocker(context.Context, string, string) (discovery.DockerSnapshot, error) {
	config := "sha256:" + strings.Repeat("a", 64)
	return discovery.DockerSnapshot{
		Containers: []discovery.DockerContainer{{
			ID: strings.Repeat("0", 64), Name: "lab-web-1", ImageReference: fixtureRepository + "@sha256:" + strings.Repeat("e", 64),
			ImageID: config, State: "running", Health: "healthy", ComposeProject: "lab", ComposeService: "web",
			ComposeDirectory: "/srv/lab", ComposeFiles: "/srv/lab/compose.yaml",
		}},
		Images: []discovery.DockerImage{{ID: config, OS: "linux", Architecture: "amd64", MetadataStatus: "observed"}},
	}, nil
}

func (f *updateFixture) InspectComposeModel(context.Context, string, string, discovery.ComposeTransaction) (string, error) {
	return strings.Repeat("3", 64), nil
}

func (f *updateFixture) RunComposeTransaction(_ context.Context, _, _ string, req discovery.ComposeTransaction) (discovery.ComposeRuntime, error) {
	f.calls = append(f.calls, req.Operation)
	if req.Operation == "status" {
		return f.runtime, nil
	}
	id := strings.Repeat("1", 64)
	if req.Operation == "rollback" {
		id = strings.Repeat("2", 64)
	}
	f.runtime = discovery.ComposeRuntime{
		Outcome: "applied", ID: id, Image: req.Image, Config: req.Config,
		State: "running", Health: "healthy", Registration: req.Registration,
	}
	return f.runtime, nil
}

type fixtureRegistry struct{}

func (fixtureRegistry) Resolve(_ context.Context, ref registry.Reference, platform registry.Platform) (registry.Resolved, error) {
	config := strings.Repeat("a", 64)
	if strings.HasSuffix(ref.Selector, "c") {
		config = strings.Repeat("b", 64)
	}
	return registry.Resolved{
		ReferenceDigest: ref.Selector, ManifestDigest: ref.Selector, Platform: platform, ConfigDigest: "sha256:" + config,
	}, nil
}

func newUpdateFixture(t *testing.T) (*dashboard, *updateFixture) {
	t.Helper()
	d, _ := newFixture(t)
	transport := &updateFixture{}
	d.transport, d.ctx = transport, t.Context()
	d.registryFor = func(string) registry.Resolver { return fixtureRegistry{} }
	return d, transport
}

func postUpdate(t *testing.T, d *dashboard, action string, body any, expected int) operation {
	return postUpdateOrigin(t, d, action, body, "http://"+testAddress, expected)
}

func postUpdateOrigin(t *testing.T, d *dashboard, action string, body any, origin string, expected int) operation {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	requestCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req := authenticatedRequest(http.MethodPost, "/api/maintenance/"+action, string(raw)).WithContext(requestCtx)
	req.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, req)
	cancel() // Browser disappearance must not cancel a submitted operation.
	if w.Code != expected {
		t.Fatalf("%s: status %d, want %d: %s", action, w.Code, expected, w.Body)
	}
	if expected != http.StatusAccepted {
		return operation{}
	}
	d.operations.mu.Lock()
	done := d.operations.done
	d.operations.mu.Unlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s did not finish", action)
	}
	return d.operations.current()
}

func TestImageOperationPublishesProgressWhileRunning(t *testing.T) {
	d, _ := newUpdateFixture(t)
	target := app.PlanTarget{HostID: "fixture"}
	reported := make(chan struct{})
	finish := make(chan struct{})
	defer close(finish)
	w := httptest.NewRecorder()
	d.submit(w, "agent-image-update", func(ctx context.Context) (any, error) {
		reportImageProgress(ctx, target, "running", "stack / app")
		close(reported)
		select {
		case <-finish:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("submit status = %d", w.Code)
	}
	select {
	case <-reported:
	case <-time.After(3 * time.Second):
		t.Fatal("no progress published")
	}
	poll := httptest.NewRecorder()
	d.ServeHTTP(poll, authenticatedRequest(http.MethodGet, "/api/maintenance/operation", ""))
	var job operation
	if poll.Code != http.StatusOK || json.Unmarshal(poll.Body.Bytes(), &job) != nil ||
		!job.Running || job.Image == nil || job.Image.Target != target || job.Image.Stage != "running" ||
		job.Image.Workload != "stack / app" || job.Image.Started.IsZero() {
		t.Fatalf("unexpected operation progress: %d %s", poll.Code, poll.Body)
	}
}

func TestWebUpdateAuthorizationAndCanaryReconciliation(t *testing.T) {
	d, transport := newUpdateFixture(t)
	if err := d.app.AddHost(app.Host{ID: "follower", Destination: "second-target"}); err != nil {
		t.Fatal(err)
	}
	var digests []string
	for i, host := range []string{"fixture", "follower"} {
		blob := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), []byte(strings.Repeat(string(rune('a'+i)), 32))...)
		created := postUpdate(t, d, "apt-plan", map[string]any{
			"host_id": host, "package": "example", "security_only": true,
			"execution": app.ExecutionSpec{HostKey: "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob), Artifact: strings.Repeat("a", 64), Service: "fixture.service"},
		}, http.StatusAccepted)
		plan := created.Result.(app.PlanRecord)
		if created.Error != "" || plan.Approval != nil || plan.Digest == "" {
			t.Fatalf("invalid plan creation: %+v", created)
		}
		postUpdateOrigin(t, d, "apt-approve", map[string]string{"id": plan.Digest, "confirm": plan.Digest}, "http://different-origin.invalid", http.StatusForbidden)
		postUpdate(t, d, "apt-approve", map[string]string{"id": plan.Digest, "confirm": strings.Repeat("0", 64)}, http.StatusBadRequest)
		before := postUpdate(t, d, "apt-start", map[string]any{"digests": []string{plan.Digest}, "confirm": strings.Repeat("0", 64)}, http.StatusAccepted)
		if before.Error != app.ErrRolloutApproval.Error() {
			t.Fatalf("unapproved rollout was not blocked: %+v", before)
		}
		approved := postUpdate(t, d, "apt-approve", map[string]string{"id": plan.Digest, "confirm": plan.Digest}, http.StatusAccepted)
		if approved.Error != "" || approved.Result.(app.PlanRecord).Approval == nil {
			t.Fatalf("missing explicit approval: %+v", approved)
		}
		digests = append(digests, plan.Digest)
	}
	if len(transport.calls) != 0 {
		t.Fatal("planning or approval dispatched a mutation")
	}
	preview := postUpdate(t, d, "apt-preview", map[string]any{"digests": digests}, http.StatusAccepted)
	ref := preview.Result.(app.RolloutPreview).ID
	postUpdateOrigin(t, d, "apt-start", map[string]any{"digests": digests, "confirm": ref}, "http://different-origin.invalid", http.StatusForbidden)
	reversed := []string{digests[1], digests[0]}
	wrong := postUpdate(t, d, "apt-start", map[string]any{"digests": reversed, "confirm": ref}, http.StatusAccepted)
	if wrong.Error != errUpdateConfirmation.Error() || len(transport.calls) != 0 {
		t.Fatalf("changed plan order bypassed review: %+v", wrong)
	}

	transport.lost = true
	start := postUpdate(t, d, "apt-start", map[string]any{"digests": digests, "confirm": ref}, http.StatusAccepted)
	job := start.Result.(app.Rollout)
	if start.Error != app.ErrRolloutPaused.Error() || job.Hosts[0].State != "unknown" || job.Hosts[1].State != "pending" {
		t.Fatalf("unexpected durable state after lost reply: %+v", start)
	}
	postUpdate(t, d, "apt-continue", map[string]string{"id": ref, "confirm": ref}, http.StatusAccepted)
	if len(transport.calls) != 1 {
		t.Fatalf("unresolved dispatch was replayed: %v", transport.calls)
	}
	reconciled := postUpdate(t, d, "apt-reconcile", map[string]string{"id": ref}, http.StatusAccepted)
	if reconciled.Error != "" || reconciled.Result.(app.Rollout).Hosts[0].State != "verified" {
		t.Fatalf("missing reconciliation: %+v", reconciled)
	}
	continued := postUpdate(t, d, "apt-continue", map[string]string{"id": ref, "confirm": ref}, http.StatusAccepted)
	if continued.Error != "" || continued.Result.(app.Rollout).Hosts[1].State != "verified" ||
		!reflect.DeepEqual(transport.calls, []string{"apply:fixture-target", "status:fixture-target", "status:fixture-target", "apply:second-target"}) {
		t.Fatalf("unexpected canary sequence: %v (%+v)", transport.calls, continued)
	}
}

func TestWebComposePlanAndVerifiedRollback(t *testing.T) {
	d, transport := newUpdateFixture(t)
	registered := postUpdate(t, d, "compose-register", map[string]any{
		"host_id": "fixture", "project": "lab", "directory": "/srv/lab", "files": []string{"/srv/lab/compose.yaml"},
	}, http.StatusAccepted)
	if registered.Error != "" {
		t.Fatal(registered.Error)
	}
	candidate := fixtureRepository + "@sha256:" + strings.Repeat("c", 64)
	input := map[string]string{"host_id": "fixture", "project": "lab", "container": "lab-web-1", "image": candidate}
	postUpdateOrigin(t, d, "compose-plan", input, "http://different-origin.invalid", http.StatusForbidden)
	created := postUpdate(t, d, "compose-plan", input, http.StatusAccepted)
	if created.Error != "" {
		t.Fatal(created.Error)
	}
	plan := created.Result.(app.ComposePlanRecord)
	ref := map[string]string{"id": plan.Digest, "confirm": plan.Digest}
	probe := postUpdate(t, d, "compose-start", ref, http.StatusAccepted)
	if probe.Error != app.ErrComposeApproval.Error() || len(transport.calls) != 0 {
		t.Fatalf("unapproved Compose dispatch: %+v", probe)
	}
	approved := postUpdate(t, d, "compose-approve", ref, http.StatusAccepted)
	if approved.Error != "" {
		t.Fatal(approved.Error)
	}
	deployed := postUpdate(t, d, "compose-start", ref, http.StatusAccepted)
	if deployed.Error != "" || deployed.Result.(app.ComposeRollout).Observation.Image != candidate {
		t.Fatalf("replacement digest was not verified: %+v", deployed)
	}
	postUpdateOrigin(t, d, "compose-rollback", ref, "http://different-origin.invalid", http.StatusForbidden)
	rollback := postUpdate(t, d, "compose-rollback", ref, http.StatusAccepted)
	if rollback.Error != "" || rollback.Result.(app.ComposeRollout).State != "rolled_back" ||
		rollback.Result.(app.ComposeRollout).Observation.Image != plan.Plan.Evidence.PreviousImage ||
		!reflect.DeepEqual(transport.calls, []string{"apply", "status", "rollback"}) {
		t.Fatalf("incorrect Compose rollback scope: %+v, %v", rollback, transport.calls)
	}
}

type vendorHostFixture struct {
	*fixtureTransport
	facts discovery.Facts
}

func (f *vendorHostFixture) Discover(_ context.Context, destination, bastion string) (discovery.Facts, error) {
	f.checkRoute(destination, bastion)
	return f.facts, nil
}

func TestWebVendorUsesSelectedHostRelease(t *testing.T) {
	d, transport := newFixture(t)
	d.ctx = t.Context()
	fixture := &vendorHostFixture{fixtureTransport: transport, facts: discovery.Facts{
		OSID: "ubuntu", OSVersion: "24.04", OSCodename: "noble", APTGetOnPath: true, DPKGOnPath: true,
	}}
	d.transport = fixture
	var sources []string
	d.vendorFetch = func(ctx context.Context, distribution, release string) (app.VendorIntelligenceStatus, error) {
		sources = append(sources, distribution+"/"+release)
		return app.VendorIntelligenceStatus{Distribution: distribution, Release: release, Freshness: "fresh"}, ctx.Err()
	}

	input := map[string]string{"host_id": "fixture"}
	discover := httptest.NewRecorder()
	d.ServeHTTP(discover, authenticatedRequest(http.MethodPost, "/api/maintenance/vendor-detect", `{"host_id":"fixture"}`))
	var detected detectedRelease
	if err := json.Unmarshal(discover.Body.Bytes(), &detected); discover.Code != http.StatusOK || err != nil ||
		!detected.Supported || detected.Distribution != "ubuntu" || detected.Codename != "noble" ||
		detected.Destination != "fixture-target" || len(sources) != 0 {
		t.Fatalf("detected release: %+v (%d %v), fetches: %v", detected, discover.Code, err, sources)
	}

	postUpdate(t, d, "vendor-refresh", map[string]string{"host_id": "fixture", "distribution": "ubuntu", "release": "noble"}, http.StatusBadRequest)
	postUpdate(t, d, "vendor-refresh", map[string]string{"host_id": "fixture", "url": "https://fixture.invalid"}, http.StatusBadRequest)
	req := authenticatedRequest(http.MethodPost, "/api/maintenance/vendor-refresh", `{"host_id":"fixture"}`)
	req.Header.Set("Origin", "http://127.0.0.1:8000")
	w := httptest.NewRecorder()
	d.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || len(sources) != 0 {
		t.Fatalf("untrusted origin initiated a vendor fetch: %d, %v", w.Code, sources)
	}

	fixture.facts = discovery.Facts{OSID: "debian", OSVersion: "12", OSCodename: "bookworm", APTGetOnPath: true, DPKGOnPath: true}
	job := postUpdate(t, d, "vendor-refresh", input, http.StatusAccepted)
	refreshed := job.Result.(vendorRefresh)
	if job.Error != "" || !reflect.DeepEqual(sources, []string{"debian/bookworm"}) ||
		refreshed.Release.Codename != "bookworm" || refreshed.Snapshot == nil ||
		refreshed.Assessment == nil || refreshed.Assessment.Configuration == nil {
		t.Fatalf("refresh did not use the live host release and assess: %+v, fetches: %v", job, sources)
	}

	fixture.facts.OSID = "fedora"
	unsupported := postUpdate(t, d, "vendor-refresh", input, http.StatusAccepted)
	report := unsupported.Result.(vendorRefresh)
	if unsupported.Error != errUnsupportedVendor.Error() || report.Release.Supported || report.Assessment != nil || len(sources) != 1 {
		t.Fatalf("unsupported host triggered vendor refresh: %+v, fetches: %v", unsupported, sources)
	}
}
