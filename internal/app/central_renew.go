package app

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
)

const centralRenewalLimit = 2

func (c centralController) renew(w http.ResponseWriter, r *http.Request) {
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
	var token string
	var generation int
	if err != nil || parseErr != nil || len(fields) != 2 || !field(fields, "lease_token", &token) ||
		!planDigestPattern.MatchString(token) || !field(fields, "generation", &generation) || generation < 1 {
		http.Error(w, "Invalid worker lease", 400)
		return
	}
	var deadline time.Time
	err = c.store.WithLock(false, func(tx local.Tx) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		for i := range journal.Records {
			entry := &journal.Records[i]
			if entry.Job.ID != id {
				continue
			}
			_, allowed := slices.BinarySearch(worker.Hosts, entry.Job.Assessment.HostID)
			lease := entry.Lease
			now := time.Now().UTC()
			if !allowed || entry.Job.State != "running" || lease == nil || lease.Worker != worker.ID || lease.Generation != generation ||
				lease.Token != token || !now.Before(lease.Deadline) || lease.Renewals >= centralRenewalLimit {
				return errCentralLease
			}
			deadline = now.Add(centralLeaseDuration)
			if !deadline.After(lease.Deadline) {
				return errCentralLease
			}
			lease.Deadline = deadline
			lease.Renewals++
			if err := journal.recordEvent(worker.ID, entry.Job, "renewed", generation, now); err != nil {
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
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Deadline time.Time `json:"deadline"`
	}{deadline})
}
