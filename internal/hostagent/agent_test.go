package hostagent

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/local"
)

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
