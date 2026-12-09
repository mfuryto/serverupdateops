package app

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const centralAuditRetention = 30 * 24 * time.Hour
const centralAuditLimit = 2048
const centralAuditPage = 100

type centralEvent struct {
	Sequence   uint64    `json:"sequence"`
	At         time.Time `json:"at"`
	ActorID    string    `json:"actor_id"`
	HostID     string    `json:"host_id"`
	JobID      string    `json:"job_id"`
	Action     string    `json:"action"`
	Generation int       `json:"generation,omitempty"`
}

type centralAuditExport struct {
	SchemaVersion int            `json:"schema_version"`
	NextAfter     uint64         `json:"next_after"`
	HasMore       bool           `json:"has_more"`
	Events        []centralEvent `json:"events"`
}

func (journal *centralJournal) recordEvent(actor string, job centralJob, action string, generation int, now time.Time) error {
	if journal.AuditSequence == math.MaxUint64 {
		return ErrCorrupt
	}
	cutoff := now.Add(-centralAuditRetention)
	journal.Audit = slices.DeleteFunc(journal.Audit, func(event centralEvent) bool { return event.At.Before(cutoff) })
	if len(journal.Audit) >= centralAuditLimit {
		journal.Audit = journal.Audit[len(journal.Audit)-centralAuditLimit+1:]
	}
	journal.AuditSequence++
	journal.Audit = append(journal.Audit, centralEvent{journal.AuditSequence, now, actor, job.Assessment.HostID, job.ID, action, generation})
	return nil
}

func validCentralAudit(journal centralJournal) bool {
	if len(journal.Audit) > centralAuditLimit {
		return false
	}
	if len(journal.Audit) == 0 {
		return journal.AuditSequence == 0
	}
	if journal.Audit[len(journal.Audit)-1].Sequence != journal.AuditSequence {
		return false
	}
	hosts := make(map[string]string, len(journal.Records))
	for _, record := range journal.Records {
		hosts[record.Job.ID] = record.Job.Assessment.HostID
	}
	var previous uint64
	for _, event := range journal.Audit {
		if event.Sequence <= previous || event.At.IsZero() || !target.ValidLabel(event.ActorID) ||
			hosts[event.JobID] != event.HostID || event.HostID == "" || event.Generation < 0 || event.Generation > maxCentralAttempts {
			return false
		}
		switch event.Action {
		case "submitted":
			if event.Generation != 0 {
				return false
			}
		case "claimed", "completed":
			if event.Generation == 0 {
				return false
			}
		case "failed":
		case "restore_interrupted":
			if event.ActorID != centralRecoveryActor || event.Generation == 0 {
				return false
			}
		default:
			return false
		}
		previous = event.Sequence
	}
	return true
}

func (c centralController) exportAudit(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.identity(r)
	if !ok || actor.Role != "auditor" {
		http.Error(w, "Forbidden", 403)
		return
	}
	var after uint64
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "Invalid audit cursor", 400)
		return
	}
	if r.URL.RawQuery != "" {
		values := query["after"]
		if len(query) != 1 || len(values) != 1 {
			http.Error(w, "Invalid audit cursor", 400)
			return
		}
		after, err = strconv.ParseUint(values[0], 10, 64)
		if err != nil {
			http.Error(w, "Invalid audit cursor", 400)
			return
		}
	}
	result := centralAuditExport{SchemaVersion: 1, NextAfter: after, Events: []centralEvent{}}
	err = c.store.WithLock(false, func(tx local.Tx) error {
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		cutoff := time.Now().UTC().Add(-centralAuditRetention)
		for _, event := range journal.Audit {
			if event.Sequence <= after || event.At.Before(cutoff) {
				continue
			}
			if _, ok := slices.BinarySearch(actor.Hosts, event.HostID); !ok {
				continue
			}
			if len(result.Events) == centralAuditPage {
				result.HasMore = true
				break
			}
			result.Events = append(result.Events, event)
			result.NextAfter = event.Sequence
		}
		return nil
	})
	if err != nil && !errors.Is(err, local.ErrStoreAbsent) {
		http.Error(w, "Audit unavailable", 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}
