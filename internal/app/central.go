package app

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const centralJobFile = "assessment-requests.json"
const maxCentralJobs = 2048

var errCentralConflict = errors.New("idempotency conflict")
var errCentralCapacity = errors.New("request store is full")

type centralIdentity struct {
	ID    string
	Role  string
	Hosts []string
}

type centralController struct {
	app        App
	identities map[string]centralIdentity
	store      local.Store
}

type centralAssessment struct {
	HostID  string `json:"host_id"`
	Profile string `json:"profile"`
}

type centralJob struct {
	SchemaVersion int                  `json:"schema_version"`
	ID            string               `json:"id"`
	Sequence      uint64               `json:"sequence"`
	Assessment    centralAssessment    `json:"assessment"`
	State         string               `json:"state"`
	SubmittedAt   time.Time            `json:"submitted_at"`
	Counts        *ConfigurationCounts `json:"counts,omitempty"`
	FinishedAt    *time.Time           `json:"finished_at,omitempty"`
}

type centralRecord struct {
	Actor         string        `json:"actor"`
	Job           centralJob    `json:"job"`
	TargetBinding string        `json:"target_binding,omitempty"`
	Lease         *centralLease `json:"lease,omitempty"`
	RequestKey    string        `json:"request_key,omitempty"`
}

type centralJournal struct {
	SchemaVersion int             `json:"schema_version"`
	Records       []centralRecord `json:"records"`
	AuditSequence uint64          `json:"audit_sequence,omitempty"`
	Audit         []centralEvent  `json:"audit,omitempty"`
	JobSequence   uint64          `json:"job_sequence,omitempty"`
}

// CentralHandler constructs the first read-only lab API with an explicit
// operator-provided mapping from certificate fingerprints to scoped roles.
func (a App) CentralHandler(input io.Reader) (http.Handler, error) {
	data, err := io.ReadAll(io.LimitReader(input, local.MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > local.MaxSize {
		return nil, ErrCorrupt
	}
	fields, version, err := decodeObject(data)
	if err != nil {
		return nil, err
	}
	if version != 1 {
		return nil, ErrVersion
	}
	var entries []json.RawMessage
	if len(fields) != 2 || !field(fields, "identities", &entries) || len(entries) == 0 || len(entries) > 128 {
		return nil, ErrCorrupt
	}
	controller := centralController{app: a, identities: make(map[string]centralIdentity, len(entries)),
		store: a.centralStore()}
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		fields, err := objectFields(entry)
		var id centralIdentity
		var fingerprint string
		if err != nil || len(fields) != 4 || !field(fields, "id", &id.ID) || !target.ValidLabel(id.ID) || id.ID == centralRecoveryActor || seen[id.ID] ||
			!field(fields, "role", &id.Role) || (id.Role != "planner" && id.Role != "observer" && id.Role != "worker" && id.Role != "auditor") ||
			!field(fields, "certificate_sha256", &fingerprint) || !planDigestPattern.MatchString(fingerprint) ||
			!field(fields, "hosts", &id.Hosts) || len(id.Hosts) == 0 || len(id.Hosts) > 256 {
			return nil, ErrCorrupt
		}
		if _, ok := controller.identities[fingerprint]; ok {
			return nil, ErrCorrupt
		}
		slices.Sort(id.Hosts)
		for i, host := range id.Hosts {
			if !target.ValidLabel(host) || (i > 0 && host == id.Hosts[i-1]) {
				return nil, ErrCorrupt
			}
		}
		seen[id.ID] = true
		controller.identities[fingerprint] = id
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/assessments", controller.submit)
	mux.HandleFunc("GET /v1/jobs/{id}", controller.get)
	mux.HandleFunc("GET /v1/audit", controller.exportAudit)
	mux.HandleFunc("POST /v1/worker/claim", controller.claim)
	mux.HandleFunc("POST /v1/worker/jobs/{id}/result", controller.workerResult)
	mux.HandleFunc("POST /v1/worker/jobs/{id}/renew", controller.renew)
	return mux, nil
}

func (c centralController) identity(r *http.Request) (centralIdentity, bool) {
	// Ignore headers asserting identity. Require a verified client chain
	// from TLS and a currently configured certificate fingerprint.
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return centralIdentity{}, false
	}
	sum := sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
	id, ok := c.identities[hex.EncodeToString(sum[:])]
	return id, ok
}

func (c centralController) submit(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.identity(r)
	if !ok || actor.Role != "planner" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || !target.ValidLabel(keys[0]) {
		http.Error(w, "Invalid idempotency key", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Invalid request", 400)
		return
	}
	fields, err := objectFields(raw)
	var assessment centralAssessment
	if err != nil || len(fields) != 2 || !field(fields, "host_id", &assessment.HostID) || !target.ValidLabel(assessment.HostID) ||
		!field(fields, "profile", &assessment.Profile) || assessment.Profile != LinuxBaselineProfile {
		http.Error(w, "Invalid assessment request", 400)
		return
	}
	if _, ok := slices.BinarySearch(actor.Hosts, assessment.HostID); !ok {
		http.Error(w, "Forbidden", 403)
		return
	}
	host, err := c.app.Host(assessment.HostID)
	if err != nil {
		if errors.Is(err, ErrNoHost) {
			http.Error(w, "Host not found", 404)
		} else {
			http.Error(w, "Inventory unavailable", 503)
		}
		return
	}
	sum := sha256.Sum256([]byte(actor.ID + "\n" + keys[0]))
	requestKey := hex.EncodeToString(sum[:])
	var job centralJob
	status := http.StatusCreated
	err = c.store.WithLock(true, func(tx local.Tx) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		journal.pruneJobs(now)
		for _, entry := range journal.Records {
			if entry.RequestKey == requestKey || (entry.RequestKey == "" && entry.Job.ID == requestKey) {
				if entry.Actor != actor.ID || entry.Job.Assessment != assessment {
					return errCentralConflict
				}
				job, status = entry.Job, http.StatusOK
				return nil
			}
		}
		if len(journal.Records) >= maxCentralJobs {
			return errCentralCapacity
		}
		if journal.JobSequence == math.MaxUint64 {
			return ErrCorrupt
		}
		var nonce [32]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		journal.JobSequence++
		job = centralJob{SchemaVersion: 1, ID: hex.EncodeToString(nonce[:]), Sequence: journal.JobSequence, Assessment: assessment, State: "queued", SubmittedAt: now}
		journal.Records = append(journal.Records, centralRecord{Actor: actor.ID, Job: job, TargetBinding: centralTargetBinding(host), RequestKey: requestKey})
		if err := journal.recordEvent(actor.ID, job, "submitted", 0, job.SubmittedAt); err != nil {
			return err
		}
		return saveCentralJournal(tx, journal)
	})
	switch {
	case errors.Is(err, errCentralConflict):
		http.Error(w, "Conflicting idempotency key", 409)
	case errors.Is(err, errCentralCapacity):
		http.Error(w, "Request store full", 503)
	case err != nil:
		http.Error(w, "Request store unavailable", 503)
	default:
		writeCentralJob(w, status, job)
	}
}

func (c centralController) get(w http.ResponseWriter, r *http.Request) {
	actor, ok := c.identity(r)
	if !ok || (actor.Role != "planner" && actor.Role != "observer") {
		http.Error(w, "Forbidden", 403)
		return
	}
	id := r.PathValue("id")
	if !planDigestPattern.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	var job centralJob
	err := c.store.WithLock(false, func(tx local.Tx) error {
		journal, err := readCentralJournal(tx)
		if err != nil {
			return err
		}
		for _, entry := range journal.Records {
			if entry.Job.ID == id {
				if _, ok := slices.BinarySearch(actor.Hosts, entry.Job.Assessment.HostID); ok {
					job = entry.Job
				}
				break
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, local.ErrStoreAbsent) {
		http.Error(w, "Request store unavailable", 503)
		return
	}
	if job.ID == "" {
		http.NotFound(w, r)
		return
	}
	writeCentralJob(w, http.StatusOK, job)
}

func readCentralJournal(tx local.Tx) (centralJournal, error) {
	data, err := tx.ReadLimit(centralJobFile, local.MaxSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return centralJournal{SchemaVersion: 1, Records: []centralRecord{}}, nil
	}
	if err != nil {
		return centralJournal{}, err
	}
	return decodeCentralJournal(data)
}

func decodeCentralJournal(data []byte) (centralJournal, error) {
	if len(data) > local.MaxSnapshotSize {
		return centralJournal{}, ErrCorrupt
	}
	var journal centralJournal
	if json.Unmarshal(data, &journal) != nil || journal.SchemaVersion != 1 || journal.Records == nil || len(journal.Records) > maxCentralJobs {
		return centralJournal{}, ErrCorrupt
	}
	canonical, err := json.Marshal(journal)
	if err != nil || !bytes.Equal(canonical, data) {
		return centralJournal{}, ErrCorrupt
	}
	seen := make(map[string]bool, len(journal.Records))
	keys := make(map[string]bool, len(journal.Records))
	watermark := journal.JobSequence
	if watermark == 0 {
		watermark = uint64(len(journal.Records))
	}
	var previous uint64
	for _, entry := range journal.Records {
		job := entry.Job
		if !target.ValidLabel(entry.Actor) || job.SchemaVersion != 1 || !planDigestPattern.MatchString(job.ID) || seen[job.ID] ||
			job.Sequence <= previous || job.Sequence > watermark || !target.ValidLabel(job.Assessment.HostID) || job.Assessment.Profile != LinuxBaselineProfile ||
			!validCentralState(entry) || job.SubmittedAt.IsZero() {
			return centralJournal{}, ErrCorrupt
		}
		key := entry.RequestKey
		if key == "" {
			key = job.ID
		}
		if !planDigestPattern.MatchString(key) || keys[key] {
			return centralJournal{}, ErrCorrupt
		}
		keys[key] = true
		seen[job.ID] = true
		previous = job.Sequence
	}
	if !validCentralAudit(journal) {
		return centralJournal{}, ErrCorrupt
	}
	return journal, nil
}

func writeCentralJob(w http.ResponseWriter, status int, job centralJob) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(job)
}
