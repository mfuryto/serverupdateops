package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type centralReady struct{ address chan string }

func (w centralReady) Write(p []byte) (int, error) {
	address, ok := strings.CutPrefix(strings.TrimSpace(string(p)), "Central lab listening on ")
	if ok {
		w.address <- address
	}
	return len(p), nil
}

func testCentralLabSSH(t *testing.T, ssh discovery.SSH, host string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certificate := func(name string, serial int64, purpose x509.ExtKeyUsage) (string, string, string) {
		t.Helper()
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{purpose},
		}
		if purpose == x509.ExtKeyUsageServerAuth {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
		if err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalPKCS8PrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		return write(name+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})), hex.EncodeToString(sum[:])
	}
	serverCert, serverKey, _ := certificate("server", 1, x509.ExtKeyUsageServerAuth)
	plannerCert, plannerKey, plannerPin := certificate("planner", 2, x509.ExtKeyUsageClientAuth)
	workerCert, workerKey, workerPin := certificate("worker", 3, x509.ExtKeyUsageClientAuth)
	caPEM := []byte{}
	for _, path := range []string{plannerCert, workerCert} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		caPEM = append(caPEM, data...)
	}
	ca := write("client-ca.pem", caPEM)
	policy := write("identities.json", []byte(`{"schema_version":1,"identities":[
	 {"id":"fixture-planner","role":"planner","certificate_sha256":"`+plannerPin+`","hosts":["`+host+`"]},
	 {"id":"fixture-worker","role":"worker","certificate_sha256":"`+workerPin+`","hosts":["`+host+`"]}]}`))
	addresses := make(chan string, 1)
	done := make(chan int, 1)
	go func() {
		done <- runCentral(ctx, []string{"serve", "--listen", "127.0.0.1:0", "--cert", serverCert, "--key", serverKey,
			"--client-ca", ca, "--identities", policy}, io.Discard, centralReady{addresses})
	}()
	defer func() { cancel(); <-done }()
	var address string
	select {
	case address = <-addresses:
	case <-ctx.Done():
		t.Fatal("central fixture did not start")
	}

	roots, err := readCentralCA(serverCert)
	if err != nil {
		t.Fatal(err)
	}
	planner, err := tls.LoadX509KeyPair(plannerCert, plannerKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{planner}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	base := "https://" + address
	request := func(method, path, body string, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Idempotency-Key", "lab-ssh-assessment")
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != want {
			t.Fatalf("status %d, want %d: %s (%v)", response.StatusCode, want, raw, err)
		}
		return raw
	}
	var job struct {
		ID     string                   `json:"id"`
		State  string                   `json:"state"`
		Counts *app.ConfigurationCounts `json:"counts"`
	}
	initial := request("POST", "/v1/assessments", `{"host_id":"`+host+`","profile":"linux-baseline@1"}`, 201)
	if json.Unmarshal(initial, &job) != nil || job.ID == "" || job.State != "queued" {
		t.Fatalf("unexpected job: %s", initial)
	}
	var diagnostics bytes.Buffer
	workerArgs := []string{"--url", base, "--cert", workerCert, "--key", workerKey, "--server-ca", serverCert}
	if code := runCentralWorker(ctx, workerArgs, &diagnostics, ssh); code != 0 {
		t.Fatalf("worker failed: %d %s", code, &diagnostics)
	}
	result := request("GET", "/v1/jobs/"+job.ID, "", 200)
	if json.Unmarshal(result, &job) != nil || job.State != "completed" || job.Counts == nil || *job.Counts != (app.ConfigurationCounts{Passed: 1, Failed: 1, Inconclusive: 1}) {
		t.Fatalf("unexpected SSH assessment summary: %s", result)
	}
	if bytes.Contains(result, []byte("synthetic-jump")) || bytes.Contains(result, []byte("127.0.0.1")) {
		t.Fatal("SSH route leaked in central job result")
	}
}
