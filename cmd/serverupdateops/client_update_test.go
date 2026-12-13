package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/webui"
)

func TestClientReleaseRestoresBinaryAndCompanionsOnFailedRestart(t *testing.T) {
	bin := t.TempDir()
	stage := filepath.Join(bin, "stage")
	files := []string{"serverupdateops", "serverupdateops-agents/serverupdateops-linux-arm"}
	write := func(root, name, version string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(version), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range files {
		write(bin, name, "old")
		write(stage, name, "new")
	}
	binary := filepath.Join(bin, files[0])
	restarts := 0
	cleanup, err := installStagedClient(t.Context(), binary, stage, files, func(_ context.Context, _ string) error {
		restarts++
		b, err := os.ReadFile(binary)
		if err != nil {
			t.Fatal(err)
		}
		if restarts == 1 && string(b) == "new" {
			return errors.New("synthetic startup failure")
		}
		if restarts != 2 || string(b) != "old" {
			t.Fatalf("unexpected restart %d with %q", restarts, b)
		}
		return nil
	})
	if !cleanup || err == nil || !strings.Contains(err.Error(), "previous client was restored") || restarts != 2 {
		t.Fatalf("rollback failed: cleanup %t, restarts %d, error %v", cleanup, restarts, err)
	}
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(bin, name))
		if err != nil || string(raw) != "old" {
			t.Fatalf("%s was not restored: %q, %v", name, raw, err)
		}
	}
}

func TestBranchWorkerRequiresTheExactPendingApproval(t *testing.T) {
	store := local.Store(filepath.Join(t.TempDir(), "state"))
	commit := strings.Repeat("a", 40)
	if err := saveClientUpdate(store, webui.ClientUpdateStatus{State: "installing", Channel: "staging", Version: commit}); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][2]string{{"main", commit}, {"staging", strings.Repeat("b", 40)}, {"staging", "HEAD"}, {"other", commit}} {
		err := applyClientBranch(t.Context(), input[0], input[1], store)
		if err == nil || err.Error() != "no approved branch update is pending" {
			t.Fatalf("unexpected branch approval result for %v: %v", input, err)
		}
	}
}

func TestAgentBatchCanBeClaimedOnlyAfterClientInstallation(t *testing.T) {
	store := local.Store(filepath.Join(t.TempDir(), "state"))
	batch := &webui.ClientAgentBatch{ID: "synthetic-approval", State: "pending"}
	status := webui.ClientUpdateStatus{Version: "v2.0.0", State: "installing", AgentBatch: batch}
	if err := saveClientUpdate(store, status); err != nil {
		t.Fatal(err)
	}
	claim := &webui.ClientAgentBatch{ID: batch.ID, State: "running"}
	if err := saveClientAgentBatch(store, "pending", claim); err == nil {
		t.Fatal("claimed rollout before client installation")
	}
	status.State = "installed"
	if err := saveClientUpdate(store, status); err != nil {
		t.Fatal(err)
	}
	if err := saveClientAgentBatch(store, "pending", claim); err != nil {
		t.Fatal(err)
	}
	if err := saveClientAgentBatch(store, "pending", claim); err == nil {
		t.Fatal("claimed rollout twice")
	}
	record := currentClientUpdate(store)
	if record.Version != status.Version || record.AgentBatch == nil || record.AgentBatch.State != "running" {
		t.Fatalf("unexpected record %+v", record)
	}
}

func TestClientUpdateStoresLargeAgentBatches(t *testing.T) {
	store := local.Store(filepath.Join(t.TempDir(), "state"))
	targets := make([]app.PlanTarget, 600)
	for i := range targets {
		targets[i] = app.PlanTarget{HostID: "synthetic-host", Destination: "operator@server.example", Registration: strings.Repeat("a", 64)}
	}
	status := webui.ClientUpdateStatus{State: "installing", Version: "v2.0.0",
		AgentBatch: &webui.ClientAgentBatch{ID: "synthetic-approval", State: "pending", Targets: targets}}
	if err := saveClientUpdate(store, status); err != nil {
		t.Fatal(err)
	}
	record := currentClientUpdate(store)
	if record.AgentBatch == nil || len(record.AgentBatch.Targets) != len(targets) {
		t.Fatal("large batch was not preserved")
	}
}
