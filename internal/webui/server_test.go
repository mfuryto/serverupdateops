package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
)

const testAddress = "127.0.0.1:19000"
const testCode = "synthetic-code"

type fixtureTransport struct {
	t       *testing.T
	calls   int
	started chan struct{}
	release chan struct{}
}

func (f *fixtureTransport) InstalledPackages(ctx context.Context, destination, bastion string) (discovery.PackageInventory, error) {
	f.checkRoute(destination, bastion)
	if f.started != nil {
		close(f.started)
		select {
		case <-f.release:
		case <-ctx.Done():
			return discovery.PackageInventory{}, ctx.Err()
		}
	}
	return discovery.PackageInventory{Release: discovery.ReleaseSupport{Distribution: "debian", Version: "12", Codename: "bookworm"}}, nil
}

func (f *fixtureTransport) InspectLinuxBaseline(_ context.Context, destination, bastion string) (discovery.LinuxBaseline, error) {
	f.checkRoute(destination, bastion)
	return discovery.LinuxBaseline{ProtectedHardlinks: "1", ProtectedSymlinks: "0", DmesgRestrict: "permission_denied"}, nil
}

func (f *fixtureTransport) checkRoute(destination, bastion string) {
	f.t.Helper()
	if destination != "fixture-target" || bastion != "fixture-jump" {
		f.t.Errorf("unexpected route %q via %q", destination, bastion)
	}
	f.calls++
}

func newFixture(t *testing.T) (*dashboard, *fixtureTransport) {
	t.Helper()
	root := t.TempDir()
	a := app.App{ConfigDir: local.Store(filepath.Join(root, "config")), StateDir: local.Store(filepath.Join(root, "state"))}
	if err := a.AddHost(app.Host{ID: "fixture", Destination: "fixture-target", Bastion: "fixture-jump"}); err != nil {
		t.Fatal(err)
	}
	probe := &fixtureTransport{t: t}
	return &dashboard{app: a, transport: probe, host: testAddress, code: testCode, running: make(chan struct{}, 1)}, probe
}

func authenticatedRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, "http://"+testAddress+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testCode)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://"+testAddress)
	}
	return req
}

func TestBrowserRequestBoundaries(t *testing.T) {
	ledger := []struct {
		name   string
		method string
		path   string
		body   string
		edit   func(*http.Request)
		status int
	}{
		{"public shell", http.MethodGet, "/", "", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusOK},
		{"unauthenticated inventory", http.MethodGet, "/api/inventory", "", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"invalid code", http.MethodGet, "/api/inventory", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong") }, http.StatusUnauthorized},
		{"duplicate authorization", http.MethodGet, "/api/inventory", "", func(r *http.Request) { r.Header.Add("Authorization", "Bearer wrong") }, http.StatusUnauthorized},
		{"rebound host", http.MethodGet, "/api/inventory", "", func(r *http.Request) { r.Host = "fixture.invalid" }, http.StatusForbidden},
		{"other loopback origin", http.MethodGet, "/api/inventory", "", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:9001") }, http.StatusForbidden},
		{"other same site", http.MethodGet, "/api/inventory", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, http.StatusForbidden},
		{"cross-site request", http.MethodPost, "/api/assessment", `{"host_id":"fixture"}`, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusForbidden},
		{"opaque origin", http.MethodPost, "/api/assessment", `{"host_id":"fixture"}`, func(r *http.Request) { r.Header.Set("Origin", "null") }, http.StatusForbidden},
		{"missing origin", http.MethodPost, "/api/assessment", `{"host_id":"fixture"}`, func(r *http.Request) { r.Header.Del("Origin") }, http.StatusForbidden},
		{"get cannot start assessment", http.MethodGet, "/api/assessment", "", nil, http.StatusMethodNotAllowed},
		{"no CORS preflight", http.MethodOptions, "/api/assessment", "", nil, http.StatusMethodNotAllowed},
		{"no rollout endpoint", http.MethodPost, "/api/rollout", "", nil, http.StatusNotFound},
		{"no inventory writes", http.MethodPost, "/api/inventory", "", nil, http.StatusMethodNotAllowed},
		{"unauthenticated registration", http.MethodPost, "/api/inventory/hosts", `{"id":"new","destination":"new-target"}`, func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"registration from another origin", http.MethodPost, "/api/inventory/hosts", `{"id":"new","destination":"new-target"}`, func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:9001") }, http.StatusForbidden},
		{"registration without origin", http.MethodPost, "/api/inventory/hosts", `{"id":"new","destination":"new-target"}`, func(r *http.Request) { r.Header.Del("Origin") }, http.StatusForbidden},
		{"registration rejects extra fields", http.MethodPost, "/api/inventory/hosts", `{"id":"new","destination":"new-target","command":"id"}`, nil, http.StatusBadRequest},
		{"registration rejects option-like destination", http.MethodPost, "/api/inventory/hosts", `{"id":"new","destination":"-oProxyCommand"}`, nil, http.StatusBadRequest},
		{"unauthenticated edit", http.MethodPost, "/api/inventory/hosts/edit", `{"before":{},"after":{}}`, func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"edit from another origin", http.MethodPost, "/api/inventory/hosts/edit", `{"before":{},"after":{}}`, func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:9001") }, http.StatusForbidden},
		{"unauthenticated delete", http.MethodPost, "/api/inventory/hosts/delete", `{"before":{},"confirm":"fixture"}`, func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized},
		{"delete from another origin", http.MethodPost, "/api/inventory/hosts/delete", `{"before":{},"confirm":"fixture"}`, func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:9001") }, http.StatusForbidden},
		{"delete without confirmation", http.MethodPost, "/api/inventory/hosts/delete", `{"before":{"id":"fixture"}}`, nil, http.StatusBadRequest},
		{"edit rejects password field", http.MethodPost, "/api/inventory/hosts/edit", `{"before":{},"after":{"password":"synthetic"}}`, nil, http.StatusBadRequest},
		{"code cannot travel in query", http.MethodGet, "/api/inventory?code=synthetic-code", "", nil, http.StatusBadRequest},
		{"unregistered host", http.MethodPost, "/api/assessment", `{"host_id":"example.invalid"}`, nil, http.StatusBadRequest},
		{"no command or destination input", http.MethodPost, "/api/assessment", `{"host_id":"fixture","destination":"example.invalid","command":"id"}`, nil, http.StatusBadRequest},
		{"trailing JSON", http.MethodPost, "/api/assessment", `{"host_id":"fixture"} {}`, nil, http.StatusBadRequest},
		{"body limit", http.MethodPost, "/api/assessment", `{"host_id":"fixture"}` + strings.Repeat(" ", 1024), nil, http.StatusBadRequest},
		{"plain form rejected", http.MethodPost, "/api/assessment", "host_id=fixture", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, http.StatusUnsupportedMediaType},
	}
	d, probe := newFixture(t)
	for _, tc := range ledger {
		t.Run(tc.name, func(t *testing.T) {
			req := authenticatedRequest(tc.method, tc.path, tc.body)
			if tc.edit != nil {
				tc.edit(req)
			}
			w := httptest.NewRecorder()
			d.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
			h := w.Header()
			if h.Get("Cache-Control") != "no-store" || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
				h.Get("Access-Control-Allow-Origin") != "" || h.Get("Set-Cookie") != "" {
				t.Fatalf("unexpected headers: %v", h)
			}
			if strings.Contains(w.Body.String(), testCode) || strings.Contains(w.Body.String(), "fixture-target") {
				t.Fatal("public or rejected request disclosed private data")
			}
		})
	}
	if probe.calls != 0 {
		t.Fatalf("rejected requests started %d probes", probe.calls)
	}
	inventory, err := d.app.Inventory()
	if err != nil || len(inventory.Hosts) != 1 || inventory.Hosts[0].ID != "fixture" {
		t.Fatalf("rejected requests changed the local inventory: %+v (%v)", inventory, err)
	}
}

func TestRegisterHostWithoutConnecting(t *testing.T) {
	d, probe := newFixture(t)
	w := httptest.NewRecorder()
	d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/inventory/hosts",
		`{"id":"new-host","destination":"new-target","bastion":"new-jump","environment":"lab","groups":["web"],"tags":["synthetic"]}`))
	if w.Code != http.StatusCreated {
		t.Fatalf("registration response: %d %s", w.Code, w.Body)
	}
	var result app.Host
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.ID != "new-host" {
		t.Fatalf("registration response: %+v (%v)", result, err)
	}

	duplicate := httptest.NewRecorder()
	d.ServeHTTP(duplicate, authenticatedRequest(http.MethodPost, "/api/inventory/hosts", `{"id":"new-host","destination":"different-target"}`))
	host, err := d.app.Host("new-host")
	if duplicate.Code != http.StatusConflict || err != nil || host.Destination != "new-target" ||
		host.Bastion != "new-jump" || host.Environment != "lab" || len(host.Groups) != 1 || host.Groups[0] != "web" ||
		len(host.Tags) != 1 || host.Tags[0] != "synthetic" {
		t.Fatalf("duplicate response %d, persisted host %+v (%v)", duplicate.Code, host, err)
	}
	if probe.calls != 0 {
		t.Fatalf("registration started %d probes", probe.calls)
	}
}

type sshCheckFixture struct {
	*fixtureTransport
	destination, bastion string
	err                  error
}

func (f *sshCheckFixture) Discover(_ context.Context, destination, bastion string) (discovery.Facts, error) {
	f.destination, f.bastion = destination, bastion
	return discovery.Facts{OSID: "debian", OSVersion: "12", Architecture: "x86_64"}, f.err
}

func TestEditHostAndCheckSSH(t *testing.T) {
	d, probe := newFixture(t)
	checked := &sshCheckFixture{fixtureTransport: probe}
	d.transport = checked
	body := `{"before":{"id":"fixture","destination":"fixture-target","bastion":"fixture-jump"},"after":{"id":"fixture","destination":"operator@edited-target","bastion":"relay@fixture-jump"}}`
	save := httptest.NewRecorder()
	d.ServeHTTP(save, authenticatedRequest(http.MethodPost, "/api/inventory/hosts/edit", body))
	if save.Code != http.StatusOK || checked.destination != "" {
		t.Fatalf("editing failed or connected to the target: %d %s", save.Code, save.Body.String())
	}
	stale := httptest.NewRecorder()
	d.ServeHTTP(stale, authenticatedRequest(http.MethodPost, "/api/inventory/hosts/edit", body))
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale inventory edit status: %d", stale.Code)
	}
	check := httptest.NewRecorder()
	d.ServeHTTP(check, authenticatedRequest(http.MethodPost, "/api/inventory/ssh-check", `{"host_id":"fixture"}`))
	if check.Code != http.StatusOK || checked.destination != "operator@edited-target" || checked.bastion != "relay@fixture-jump" {
		t.Fatalf("SSH check did not use the corrected route: %d %+v", check.Code, checked)
	}
	checked.err = discovery.ErrAuth
	failed := httptest.NewRecorder()
	d.ServeHTTP(failed, authenticatedRequest(http.MethodPost, "/api/inventory/ssh-check", `{"host_id":"fixture"}`))
	if failed.Code != http.StatusBadGateway || !strings.Contains(failed.Body.String(), "SSH username") || strings.Contains(failed.Body.String(), "edited-target") {
		t.Fatalf("bad SSH diagnostic: %d %s", failed.Code, failed.Body.String())
	}
}

func TestRenameAndDeleteInventoryEntry(t *testing.T) {
	d, probe := newFixture(t)
	const original = `{"id":"fixture","destination":"fixture-target","bastion":"fixture-jump"}`
	const renamed = `{"id":"renamed","destination":"fixture-target","bastion":"fixture-jump"}`
	cases := []struct {
		path, body string
		status     int
	}{
		{"edit", `{"before":` + original + `,"after":` + renamed + `}`, http.StatusOK},
		{"delete", `{"before":` + original + `,"confirm":"fixture"}`, http.StatusNotFound},
		{"delete", `{"before":` + renamed + `,"confirm":"fixture"}`, http.StatusBadRequest},
		{"delete", `{"before":` + renamed + `,"confirm":"renamed"}`, http.StatusOK},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/inventory/hosts/"+tc.path, tc.body))
		if w.Code != tc.status {
			t.Fatalf("%s status = %d, want %d: %s", tc.path, w.Code, tc.status, w.Body.String())
		}
	}
	inventory := httptest.NewRecorder()
	d.ServeHTTP(inventory, authenticatedRequest(http.MethodGet, "/api/inventory", ""))
	if inventory.Code != http.StatusOK || !strings.Contains(inventory.Body.String(), `"hosts":[]`) ||
		strings.Contains(inventory.Body.String(), "retired_ids") || probe.calls != 0 {
		t.Fatalf("unexpected inventory or SSH calls: %d %s %d", inventory.Code, inventory.Body, probe.calls)
	}
	reuse := httptest.NewRecorder()
	d.ServeHTTP(reuse, authenticatedRequest(http.MethodPost, "/api/inventory/hosts", original))
	if reuse.Code != http.StatusCreated || !strings.Contains(reuse.Body.String(), `"registration":`) {
		t.Fatalf("the newly saved registration was not returned: %d %s", reuse.Code, reuse.Body)
	}
	stale := httptest.NewRecorder()
	d.ServeHTTP(stale, authenticatedRequest(http.MethodPost, "/api/inventory/hosts/delete",
		`{"before":`+original+`,"confirm":"fixture"}`))
	if stale.Code != http.StatusConflict {
		t.Fatalf("the old edit was accepted for the reused ID: %d %s", stale.Code, stale.Body)
	}
}

func TestAssessmentThroughRegisteredRoute(t *testing.T) {
	d, probe := newFixture(t)
	inventory := httptest.NewRecorder()
	d.ServeHTTP(inventory, authenticatedRequest(http.MethodGet, "/api/inventory", ""))
	if inventory.Code != http.StatusOK || !strings.Contains(inventory.Body.String(), "fixture-target") {
		t.Fatalf("inventory response: %d %s", inventory.Code, inventory.Body)
	}

	probe.started, probe.release = make(chan struct{}), make(chan struct{})
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/assessment", `{"host_id":"fixture"}`))
		result <- w
	}()
	<-probe.started
	overlap := httptest.NewRecorder()
	d.ServeHTTP(overlap, authenticatedRequest(http.MethodPost, "/api/assessment", `{"host_id":"fixture"}`))
	close(probe.release)
	w := <-result
	if overlap.Code != http.StatusTooManyRequests || w.Code != http.StatusOK || probe.calls != 2 {
		t.Fatalf("assessment status %d, overlapping status %d, probes %d", w.Code, overlap.Code, probe.calls)
	}
	var report assessmentReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.HostID != "fixture" || report.Packages == nil || report.Packages.Coverage != "unavailable" {
		t.Fatalf("missing advisory coverage was not represented: %+v", report)
	}
	if report.Configuration == nil || len(report.Configuration.Checks) != 3 ||
		report.Configuration.Checks[1].Result != "fail" || report.Configuration.Checks[2].Result != "permission_denied" {
		t.Fatalf("incomplete configuration evidence: %+v", report.Configuration)
	}
}

func TestPriorityKeepsCountsAndHighestFindings(t *testing.T) {
	pkg := discovery.InstalledPackage{Binary: "fixture-bin", Architecture: "amd64", BinaryVersion: "1.0+b2", SourceVersion: "1.0"}
	report := app.IntelligenceAssessment{
		Findings:  make([]app.PackageFinding, maxDisplayedFindings+5),
		Freshness: "stale",
	}
	for i := range report.Findings {
		report.Findings[i] = app.PackageFinding{Package: pkg, Advisory: intelligence.Advisory{Severity: "low"}, Result: "affected"}
	}
	tail := report.Findings[maxDisplayedFindings:]
	tail[0].Advisory.Severity = "critical"
	tail[1].Advisory.Severity, tail[1].Advisory.BinaryPackage = "high", "fixture-bin"
	tail[2].Result = "unknown"
	tail[3].Result = "not_affected"
	tail[4].Result = "installed_version_at_or_above_fix"
	got := summarizePackages(report)
	if got.Freshness != "stale" || got.Affected != maxDisplayedFindings+2 || got.NeedsReview != 1 ||
		len(got.Findings) != maxDisplayedFindings || got.Findings[0].Priority != "critical" ||
		got.Findings[0].Installed != "1.0" || got.Findings[1].Priority != "high" || got.Findings[1].Installed != "1.0+b2" {
		t.Fatalf("incorrect priority or counts: affected %d, unresolved %d, first findings %+v", got.Affected, got.NeedsReview, got.Findings[:min(2, len(got.Findings))])
	}
}
