package hostagent

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/local"
)

func TestWorkerStatusRecognizesCollectedUnits(t *testing.T) {
	exit := errors.New("systemctl exited unsuccessfully")
	if !workerStopped("LoadState=not-found\nActiveState=inactive\n", exit) ||
		!workerStopped("LoadState=loaded\nActiveState=failed\n", nil) ||
		workerStopped("LoadState=loaded\nActiveState=active\n", nil) ||
		workerStopped("", exit) {
		t.Fatal("worker status confused an active or unknown unit with a stopped one")
	}
}

func TestAgentPersistsAndReloadsTheCompleteAPTSelection(t *testing.T) {
	store := local.Store(filepath.Join(t.TempDir(), "agent"))
	selected := make([]agentwire.APTSelection, 1700)
	for i := range selected {
		selected[i] = agentwire.APTSelection{Package: fmt.Sprintf("fixture-%04d", i), Architecture: "arm64", Candidate: "1:2.0-1"}
	}
	data, err := json.Marshal(selected)
	if err != nil || len(data) <= local.MaxSize {
		t.Fatalf("test needs a request larger than the ordinary local state limit: %d (%v)", len(data), err)
	}
	id := strings.Repeat("b", 64)
	if err := store.WithLock(true, func(tx local.Tx) error {
		return writeJob(tx, job{Request: agentwire.Request{ID: id, Action: agentwire.APTUpgradeSelected, Data: data},
			Response: agentwire.Response{State: "running"}, Started: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.WithLock(false, func(tx local.Tx) error {
		record, err := readJob(tx, id)
		if err == nil && string(record.Request.Data) != string(data) {
			t.Error("the saved request differs from the complete reviewed selection")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAgentDoesNotRelaunchRecordedOrConcurrentMutation(t *testing.T) {
	store := local.Store(filepath.Join(t.TempDir(), "agent"))
	prior := agentwire.Request{Version: 1, ID: strings.Repeat("a", 64), Action: "apt-upgrade", At: time.Now()}
	result := success("verified")
	if err := store.WithLock(true, func(tx local.Tx) error {
		if err := writeJob(tx, job{Request: prior, Response: result, Started: time.Now()}); err != nil {
			return err
		}
		raw, _ := json.Marshal(prior.ID)
		return tx.Replace(latest, raw)
	}); err != nil {
		t.Fatal(err)
	}
	if replay := dispatch(t.Context(), store, prior); replay.State != "ok" || string(replay.Data) != string(result.Data) {
		t.Fatalf("recorded job result was not reused: %+v", replay)
	}
	if err := store.WithLock(false, func(tx local.Tx) error {
		return writeJob(tx, job{Request: prior, Response: agentwire.Response{State: "running"}, Started: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	newJob := prior
	newJob.ID = strings.Repeat("b", 64)
	if reply := dispatch(t.Context(), store, newJob); reply.State != "failed" || !strings.Contains(reply.Detail, "Another update") {
		t.Fatalf("concurrent mutation was not blocked: %+v", reply)
	}
}

func TestNextWorkerWaitsForPreviousWorkerToReleaseLock(t *testing.T) {
	store := local.Store(filepath.Join(t.TempDir(), "agent"))
	id := strings.Repeat("b", 64)
	record := job{Request: agentwire.Request{ID: id, Action: "ping"},
		Response: agentwire.Response{State: "running"}, Started: time.Now()}
	if err := store.WithLock(true, func(tx local.Tx) error { return writeJob(tx, record) }); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	workerLock := local.Store(filepath.Join(string(store), "worker"))
	if err := workerLock.WithLock(true, func(local.Tx) error {
		go func() { result <- runWorker(t.Context(), store, id) }()
		select {
		case err := <-result:
			t.Errorf("next worker exited while the previous worker held the lock: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if t.Failed() {
		return
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("next worker did not finish after the previous worker released the lock")
	}
	if reply := status(store, id); reply.State != "ok" {
		t.Fatalf("next worker did not save a completed receipt: %+v", reply)
	}
}
