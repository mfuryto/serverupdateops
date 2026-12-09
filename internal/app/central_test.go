package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
)

func fixtureClientCertificate(t *testing.T, serial int64) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: cert}, cert
}

func TestCentralLabMutualTLSAndScopedRequests(t *testing.T) {
	a := App{ConfigDir: local.Store(filepath.Join(t.TempDir(), "config")), StateDir: local.Store(filepath.Join(t.TempDir(), "state"))}
	for _, host := range []string{"fixture-one", "fixture-two"} {
		if err := a.AddHost(Host{ID: host, Destination: "private-route-" + host}); err != nil {
			t.Fatal(err)
		}
	}
	planner, plannerCert := fixtureClientCertificate(t, 1)
	observer, observerCert := fixtureClientCertificate(t, 2)
	unmapped, unmappedCert := fixtureClientCertificate(t, 3)
	worker, workerCert := fixtureClientCertificate(t, 4)
	replacement, replacementCert := fixtureClientCertificate(t, 5)
	auditor, auditorCert := fixtureClientCertificate(t, 6)
	otherAuditor, otherAuditCert := fixtureClientCertificate(t, 7)
	roots := x509.NewCertPool()
	for _, cert := range []*x509.Certificate{plannerCert, observerCert, unmappedCert, workerCert, replacementCert, auditorCert, otherAuditCert} {
		roots.AddCert(cert)
	}
	fingerprint := func(cert *x509.Certificate) string { sum := sha256.Sum256(cert.Raw); return hex.EncodeToString(sum[:]) }
	policy := `{"schema_version":1,"identities":[
		{"id":"lab-planner","role":"planner","certificate_sha256":"` + fingerprint(plannerCert) + `","hosts":["fixture-one","fixture-two"]},
		{"id":"lab-observer","role":"observer","certificate_sha256":"` + fingerprint(observerCert) + `","hosts":["fixture-two"]},
		{"id":"lab-worker","role":"worker","certificate_sha256":"` + fingerprint(workerCert) + `","hosts":["fixture-one"]},
		{"id":"replacement","role":"worker","certificate_sha256":"` + fingerprint(replacementCert) + `","hosts":["fixture-one"]},
		{"id":"lab-auditor","role":"auditor","certificate_sha256":"` + fingerprint(auditorCert) + `","hosts":["fixture-one"]},
		{"id":"other-auditor","role":"auditor","certificate_sha256":"` + fingerprint(otherAuditCert) + `","hosts":["fixture-two"]}]}`
	start := func(controller App) *httptest.Server {
		t.Helper()
		handler, err := controller.CentralHandler(strings.NewReader(policy))
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(handler)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	server := start(a)
	makeClient := func(server *httptest.Server, certs ...tls.Certificate) *http.Client {
		config := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		config.Certificates = certs
		transport := &http.Transport{TLSClientConfig: config}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 5 * time.Second}
	}
	request := func(server *httptest.Server, client *http.Client, method, path, host string, want int) []byte {
		t.Helper()
		body := `{"host_id":"` + host + `","profile":"linux-baseline@1"}`
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Idempotency-Key", "fixture-key")
		req.Header.Set("X-Actor", "lab-planner")
		res, err := client.Do(req)
		if want == 0 {
			if err == nil {
				res.Body.Close()
				t.Fatal("client without certificate completed TLS")
			}
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want {
			t.Fatalf("status %d, want %d, body %s (%v)", res.StatusCode, want, raw, err)
		}
		return raw
	}
	post := "/v1/assessments"
	request(server, makeClient(server), "POST", post, "fixture-one", 0)
	request(server, makeClient(server, unmapped), "POST", post, "fixture-one", 403)
	request(server, makeClient(server, observer), "POST", post, "fixture-two", 403)
	pc := makeClient(server, planner)
	raw := request(server, pc, "POST", post, "fixture-one", 201)
	if strings.Contains(string(raw), "private-route") || strings.Contains(string(raw), "lab-planner") {
		t.Fatal("private routing or actor data leaked")
	}
	var job centralJob
	if json.Unmarshal(raw, &job) != nil || job.State != "queued" || job.Sequence != 1 {
		t.Fatalf("unexpected job: %s", raw)
	}
	path := "/v1/jobs/" + job.ID
	request(server, makeClient(server, observer), "GET", path, "", 404)
	request(server, pc, "GET", path, "", 200)
	request(server, pc, "POST", post, "fixture-two", 409)
	restarted := start(a)
	replay := request(restarted, makeClient(restarted, planner), "POST", post, "fixture-one", 200)
	if string(raw) != string(replay) {
		t.Fatalf("restart did not preserve idempotent response")
	}
	oldWorker := makeClient(restarted, worker)
	newWorker := makeClient(restarted, replacement)
	request(restarted, oldWorker, "GET", path, "", 403)
	raw = request(restarted, oldWorker, "POST", "/v1/worker/claim", "", 200)
	var first centralAssignment
	if json.Unmarshal(raw, &first) != nil || first.ID != job.ID || first.Generation != 1 {
		t.Fatalf("unexpected first claim: %s", raw)
	}
	request(restarted, newWorker, "POST", "/v1/worker/claim", "", 204)
	for i := 0; i < 3; i++ {
		reply, err := centralWorkerRequest(t.Context(), oldWorker, restarted.URL+"/v1/worker/jobs/"+first.ID+"/renew",
			[]byte(`{"generation":1,"lease_token":"`+first.Token+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		want := 200
		if i == 2 {
			want = 409
		}
		if reply.StatusCode != want {
			t.Fatalf("renew %d returned %d, want %d", i, reply.StatusCode, want)
		}
		reply.Body.Close()
	}

	backupDir := filepath.Join(t.TempDir(), "backup")
	if summary, err := a.BackupCentral(t.Context(), backupDir, "fixture"); err != nil || summary.Requests != 1 {
		t.Fatalf("backup failed: %+v %v", summary, err)
	}
	if _, err := a.BackupCentral(t.Context(), backupDir, "fixture"); !errors.Is(err, ErrCentralBackupExists) {
		t.Fatalf("existing backup replaced: %v", err)
	}
	restored := App{ConfigDir: a.ConfigDir, StateDir: local.Store(filepath.Join(t.TempDir(), "restored"))}
	if err := restored.WithCentralController(func() error {
		if _, err := restored.RestoreCentral(t.Context(), backupDir, "fixture"); !errors.Is(err, ErrCentralControllerActive) {
			t.Fatalf("restore while controller lock held: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	summary, err := restored.RestoreCentral(t.Context(), backupDir, "fixture")
	if err != nil || summary.Interrupted != 1 {
		t.Fatalf("restore did not invalidate running work: %+v %v", summary, err)
	}
	if _, err := restored.RestoreCentral(t.Context(), backupDir, "fixture"); !errors.Is(err, ErrCentralRestoreExists) {
		t.Fatalf("existing restored or live journal was replaced: %v", err)
	}
	restoredServer := start(restored)
	restoredPlanner := makeClient(restoredServer, planner)
	restoredRaw := request(restoredServer, restoredPlanner, "GET", path, "", 200)
	var restoredJob centralJob
	if json.Unmarshal(restoredRaw, &restoredJob) != nil || restoredJob.State != "interrupted" {
		t.Fatalf("restored job disposition: %s", restoredRaw)
	}
	staleReply, err := centralWorkerRequest(t.Context(), makeClient(restoredServer, worker), restoredServer.URL+"/v1/worker/jobs/"+first.ID+"/result",
		[]byte(`{"generation":1,"state":"failed","lease_token":"`+first.Token+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	staleReply.Body.Close()
	if staleReply.StatusCode != 409 {
		t.Fatalf("restored controller accepted a pre-backup lease")
	}

	// Simulate a missed lease deadline without delaying the test.
	store := local.Store(filepath.Join(string(a.StateDir), "central"))
	if err := store.WithLock(false, func(tx local.Tx) error {
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		journal.Records[0].Lease.Deadline = time.Now().Add(-time.Second)
		return saveCentralJournal(tx, journal)
	}); err != nil {
		t.Fatal(err)
	}
	probe := configurationObserver(func(_ context.Context, dest, bastion string) (discovery.LinuxBaseline, error) {
		if dest != "private-route-fixture-one" || bastion != "" {
			t.Fatal("worker did not use its registered local route")
		}
		return discovery.LinuxBaseline{ProtectedHardlinks: "1", ProtectedSymlinks: "0", DmesgRestrict: "permission_denied"}, nil
	})
	if processed, err := a.RunCentralWorker(t.Context(), newWorker, restarted.URL, probe); !processed || err != nil {
		t.Fatalf("replacement did not complete the expired assignment: %v %v", processed, err)
	}
	reply, err := centralWorkerRequest(t.Context(), oldWorker, restarted.URL+"/v1/worker/jobs/"+first.ID+"/result",
		[]byte(`{"generation":1,"state":"failed","lease_token":"`+first.Token+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	reply.Body.Close()
	if reply.StatusCode != 409 {
		t.Fatalf("late worker result accepted: %d", reply.StatusCode)
	}
	raw = request(restarted, makeClient(restarted, planner), "GET", path, "", 200)
	if json.Unmarshal(raw, &job) != nil || job.State != "completed" || job.Counts == nil || *job.Counts != (ConfigurationCounts{1, 1, 1}) {
		t.Fatalf("unexpected persisted result: %s", raw)
	}

	request(restarted, oldWorker, "GET", "/v1/audit", "", 403)
	request(restarted, makeClient(restarted, auditor), "GET", path, "", 403)
	auditRaw := request(restarted, makeClient(restarted, auditor), "GET", "/v1/audit", "", 200)
	var audit centralAuditExport
	if json.Unmarshal(auditRaw, &audit) != nil || len(audit.Events) != 6 || audit.NextAfter != 6 ||
		audit.Events[0].Action != "submitted" || audit.Events[1].ActorID != "lab-worker" ||
		audit.Events[2].Action != "renewed" || audit.Events[4].Generation != 2 || audit.Events[5].Action != "completed" ||
		strings.Contains(string(auditRaw), "private-route") || strings.Contains(string(auditRaw), "fixture-key") {
		t.Fatalf("unexpected audit events: %s", auditRaw)
	}
	auditRaw = request(restarted, makeClient(restarted, otherAuditor), "GET", "/v1/audit", "", 200)
	if json.Unmarshal(auditRaw, &audit) != nil || len(audit.Events) != 0 {
		t.Fatalf("cross-scope audit data: %s", auditRaw)
	}
	auditRaw = request(restarted, makeClient(restarted, auditor), "GET", "/v1/audit?after=5", "", 200)
	if json.Unmarshal(auditRaw, &audit) != nil || len(audit.Events) != 1 || audit.Events[0].Sequence != 6 {
		t.Fatalf("audit cursor returned wrong events: %s", auditRaw)
	}

	// Expire the terminal job and associated audit records and reuse the
	// key. A new request receives a different ID and a higher sequence.
	if err := store.WithLock(false, func(tx local.Tx) error {
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		then := time.Now().UTC().Add(-31 * 24 * time.Hour)
		journal.Records[0].Job.SubmittedAt = then
		journal.Records[0].Job.FinishedAt = &then
		for i := range journal.Audit {
			journal.Audit[i].At = then
		}
		return saveCentralJournal(tx, journal)
	}); err != nil {
		t.Fatal(err)
	}
	newRaw := request(restarted, makeClient(restarted, planner), "POST", post, "fixture-one", 201)
	var next centralJob
	if json.Unmarshal(newRaw, &next) != nil || next.ID == job.ID || next.Sequence != 2 {
		t.Fatalf("retention reused the job identity or sequence: %s", newRaw)
	}
	request(restarted, makeClient(restarted, planner), "GET", path, "", 404)

}
