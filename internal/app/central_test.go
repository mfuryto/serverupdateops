package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	roots := x509.NewCertPool()
	for _, cert := range []*x509.Certificate{plannerCert, observerCert, unmappedCert} {
		roots.AddCert(cert)
	}
	fingerprint := func(cert *x509.Certificate) string { sum := sha256.Sum256(cert.Raw); return hex.EncodeToString(sum[:]) }
	policy := `{"schema_version":1,"identities":[
		{"id":"lab-planner","role":"planner","certificate_sha256":"` + fingerprint(plannerCert) + `","hosts":["fixture-one","fixture-two"]},
		{"id":"lab-observer","role":"observer","certificate_sha256":"` + fingerprint(observerCert) + `","hosts":["fixture-two"]}]}`
	start := func() *httptest.Server {
		t.Helper()
		handler, err := a.CentralHandler(strings.NewReader(policy))
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(handler)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	server := start()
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
	restarted := start()
	replay := request(restarted, makeClient(restarted, planner), "POST", post, "fixture-one", 200)
	if string(raw) != string(replay) {
		t.Fatalf("restart did not preserve idempotent response")
	}
}
