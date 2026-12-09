package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const centralLeaseDuration = 90 * time.Second
const centralWorkerBudget = 30 * time.Second
const maxCentralAttempts = 3

var errCentralLease = errors.New("stale or invalid worker lease")
var ErrCentralWorker = errors.New("central worker request failed")

type centralLease struct {
	Worker     string    `json:"worker"`
	Generation int       `json:"generation"`
	Deadline   time.Time `json:"deadline"`
	Token      string    `json:"lease_token,omitempty"`
	Renewals   int       `json:"renewals,omitempty"`
}

type centralAssignment struct {
	ID            string            `json:"id"`
	Assessment    centralAssessment `json:"assessment"`
	TargetBinding string            `json:"target_binding"`
	Generation    int               `json:"generation"`
	Deadline      time.Time         `json:"deadline"`
	Token         string            `json:"lease_token"`
}

type centralOutcome struct {
	Token      string               `json:"lease_token"`
	Generation int                  `json:"generation"`
	State      string               `json:"state"`
	Counts     *ConfigurationCounts `json:"counts,omitempty"`
}

func centralTargetBinding(host Host) string {
	digest, _ := digestPlan(PlanTarget{host.ID, host.Destination, host.Bastion})
	return digest
}

func (c centralController) claim(w http.ResponseWriter, r *http.Request) {
	worker, ok := c.identity(r)
	if !ok || worker.Role != "worker" {
		http.Error(w, "Forbidden", 403)
		return
	}
	var assignment centralAssignment
	err := c.store.WithLock(true, func(tx local.Tx) error {
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		changed := false
		for i := range journal.Records {
			if err := r.Context().Err(); err != nil {
				return err
			}
			entry := &journal.Records[i]
			if _, ok := slices.BinarySearch(worker.Hosts, entry.Job.Assessment.HostID); !ok {
				continue
			}
			now := time.Now().UTC()
			attempt := 0
			switch entry.Job.State {
			case "queued":
			case "running":
				if now.Before(entry.Lease.Deadline) {
					continue
				}
				attempt = entry.Lease.Generation
			default:
				continue
			}
			if attempt >= maxCentralAttempts {
				entry.Job.State, entry.Lease = "failed", nil
				entry.Job.FinishedAt = centralFinishedAt(entry.Job, now)
				if err := journal.recordEvent(worker.ID, entry.Job, "failed", attempt, now); err != nil {
					return err
				}
				changed = true
				continue
			}
			// Old unbound requests and routes that have drifted require a
			// new submission before any worker is allowed to contact a host.
			host, err := c.app.Host(entry.Job.Assessment.HostID)
			if entry.TargetBinding == "" || errors.Is(err, ErrNoHost) ||
				(err == nil && centralTargetBinding(host) != entry.TargetBinding) {
				entry.Job.State, entry.Lease = "failed", nil
				entry.Job.FinishedAt = centralFinishedAt(entry.Job, now)
				if err := journal.recordEvent(worker.ID, entry.Job, "failed", attempt, now); err != nil {
					return err
				}
				changed = true
				continue
			}
			if err != nil {
				return err
			}
			now = time.Now().UTC()
			var nonce [32]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return err
			}
			entry.Lease = &centralLease{Worker: worker.ID, Generation: attempt + 1, Deadline: now.Add(centralLeaseDuration), Token: hex.EncodeToString(nonce[:])}
			entry.Job.State = "running"
			if err := journal.recordEvent(worker.ID, entry.Job, "claimed", entry.Lease.Generation, now); err != nil {
				return err
			}
			assignment = centralAssignment{entry.Job.ID, entry.Job.Assessment, entry.TargetBinding, entry.Lease.Generation, entry.Lease.Deadline, entry.Lease.Token}
			changed = true
			break
		}
		if !changed {
			return nil
		}
		return saveCentralJournal(tx, journal)
	})
	if err != nil {
		http.Error(w, "Request store unavailable", 503)
		return
	}
	if assignment.ID == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(assignment)
}

func (c centralController) workerResult(w http.ResponseWriter, r *http.Request) {
	worker, ok := c.identity(r)
	if !ok || worker.Role != "worker" {
		http.Error(w, "Forbidden", 403)
		return
	}
	id := r.PathValue("id")
	if !planDigestPattern.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	fields, parseErr := objectFields(raw)
	var outcome centralOutcome
	if err != nil || parseErr != nil || !field(fields, "generation", &outcome.Generation) || outcome.Generation < 1 ||
		!field(fields, "lease_token", &outcome.Token) || !planDigestPattern.MatchString(outcome.Token) ||
		!field(fields, "state", &outcome.State) || !readCentralCounts(fields, &outcome) {
		http.Error(w, "Invalid worker result", 400)
		return
	}
	err = c.store.WithLock(false, func(tx local.Tx) error {
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		for i := range journal.Records {
			entry := &journal.Records[i]
			if entry.Job.ID != id {
				continue
			}
			if _, ok := slices.BinarySearch(worker.Hosts, entry.Job.Assessment.HostID); !ok {
				return errCentralLease
			}
			if entry.Lease == nil || entry.Lease.Worker != worker.ID || entry.Lease.Generation != outcome.Generation || entry.Lease.Token != outcome.Token {
				return errCentralLease
			}
			if entry.Job.State != "running" {
				if entry.Job.State == outcome.State && equalCounts(entry.Job.Counts, outcome.Counts) {
					return nil
				}
				return errCentralLease
			}
			if !time.Now().UTC().Before(entry.Lease.Deadline) {
				return errCentralLease
			}
			entry.Job.State, entry.Job.Counts = outcome.State, outcome.Counts
			entry.Job.FinishedAt = centralFinishedAt(entry.Job, time.Now().UTC())
			if err := journal.recordEvent(worker.ID, entry.Job, outcome.State, outcome.Generation, time.Now().UTC()); err != nil {
				return err
			}
			return saveCentralJournal(tx, journal)
		}
		return errCentralLease
	})
	if errors.Is(err, errCentralLease) || errors.Is(err, local.ErrStoreAbsent) {
		http.Error(w, "Stale or invalid lease", 409)
		return
	}
	if err != nil {
		http.Error(w, "Request store unavailable", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func readCentralCounts(fields map[string]json.RawMessage, outcome *centralOutcome) bool {
	switch outcome.State {
	case "failed":
		return len(fields) == 3
	case "completed":
		if len(fields) != 4 {
			return false
		}
		countFields, err := objectFields(fields["counts"])
		var counts ConfigurationCounts
		if err != nil || len(countFields) != 3 || !field(countFields, "passed", &counts.Passed) ||
			!field(countFields, "failed", &counts.Failed) || !field(countFields, "inconclusive", &counts.Inconclusive) ||
			!validCentralCounts(&counts) {
			return false
		}
		// Reject nulls, which otherwise decode as zero integers.
		for _, value := range countFields {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return false
			}
		}
		outcome.Counts = &counts
		return true
	default:
		return false
	}
}

func equalCounts(a, b *ConfigurationCounts) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func validCentralCounts(counts *ConfigurationCounts) bool {
	n := len(linuxBaselineKeys)
	return counts != nil && counts.Passed >= 0 && counts.Passed <= n && counts.Failed >= 0 && counts.Failed <= n &&
		counts.Inconclusive >= 0 && counts.Inconclusive <= n && counts.Passed+counts.Failed+counts.Inconclusive == n
}

func validCentralState(entry centralRecord) bool {
	if entry.TargetBinding != "" && !planDigestPattern.MatchString(entry.TargetBinding) {
		return false
	}
	if lease := entry.Lease; lease != nil {
		if !target.ValidLabel(lease.Worker) || lease.Generation < 1 || lease.Generation > maxCentralAttempts ||
			lease.Renewals < 0 || lease.Renewals > centralRenewalLimit || lease.Deadline.IsZero() || entry.TargetBinding == "" || (lease.Token != "" && !planDigestPattern.MatchString(lease.Token)) {
			return false
		}
	}
	if entry.Job.FinishedAt != nil && (entry.Job.FinishedAt.Before(entry.Job.SubmittedAt) || entry.Job.State == "running" || entry.Job.State == "queued") {
		return false
	}
	switch entry.Job.State {
	case "queued":
		return entry.Lease == nil && entry.Job.Counts == nil
	case "running":
		return entry.Lease != nil && entry.Job.Counts == nil
	case "failed":
		return entry.Job.Counts == nil
	case "interrupted":
		return entry.Lease == nil && entry.Job.Counts == nil
	case "completed":
		return entry.Lease != nil && validCentralCounts(entry.Job.Counts)
	default:
		return false
	}
}

func saveCentralJournal(tx local.Tx, journal centralJournal) error {
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	return tx.ReplaceLimit(centralJobFile, data, local.MaxSnapshotSize)
}

// RunCentralWorker claims and processes at most one read-only assessment.
// The worker uses its own registered inventory and configured SSH identity.
func (a App) RunCentralWorker(ctx context.Context, client *http.Client, baseURL string, observer ConfigurationInspector) (bool, error) {
	response, err := centralWorkerRequest(ctx, client, baseURL+"/v1/worker/claim", nil)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent {
		return false, nil
	}
	if response.StatusCode != http.StatusOK {
		return false, ErrCentralWorker
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	var assignment centralAssignment
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &assignment) != nil ||
		!planDigestPattern.MatchString(assignment.Token) || !planDigestPattern.MatchString(assignment.ID) || !planDigestPattern.MatchString(assignment.TargetBinding) ||
		!target.ValidLabel(assignment.Assessment.HostID) || assignment.Assessment.Profile != LinuxBaselineProfile ||
		assignment.Generation < 1 || assignment.Generation > maxCentralAttempts || !assignment.Deadline.After(time.Now()) {
		return false, ErrCentralWorker
	}
	outcome := centralOutcome{Token: assignment.Token, Generation: assignment.Generation, State: "failed"}
	host, err := a.Host(assignment.Assessment.HostID)
	if err == nil && centralTargetBinding(host) == assignment.TargetBinding {
		probe, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(centralWorkerBudget), assignment.Deadline))
		assessment, err := assessLinuxConfiguration(probe, host, observer)
		cancel()
		if err == nil {
			counts := ConfigurationCounts{}
			for _, check := range assessment.Checks {
				switch check.Result {
				case "pass":
					counts.Passed++
				case "fail":
					counts.Failed++
				default:
					counts.Inconclusive++
				}
			}
			outcome.State, outcome.Counts = "completed", &counts
		}
	}
	payload, err := json.Marshal(outcome)
	if err != nil {
		return true, err
	}
	reply, err := centralWorkerRequest(ctx, client, baseURL+"/v1/worker/jobs/"+assignment.ID+"/result", payload)
	if err != nil {
		return true, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusNoContent || outcome.State != "completed" {
		return true, ErrCentralWorker
	}
	return true, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func centralWorkerRequest(ctx context.Context, client *http.Client, url string, payload []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrCentralWorker
	}
	if len(payload) != 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, ErrCentralWorker
	}
	return response, nil
}
