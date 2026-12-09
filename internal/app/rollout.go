package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const rolloutFile = "rollouts.json"

var (
	ErrRolloutApproval = errors.New("rollout requires an approved, unexpired execution plan")
	ErrRolloutPaused   = errors.New("rollout paused; reconcile the unresolved host before continuing")
	ErrRolloutFailed   = errors.New("rollout stopped at a failed or denied host")
	ErrRolloutExists   = errors.New("rollout already exists; use status, reconcile or continue")
	ErrRolloutMissing  = errors.New("rollout not found")
)

type Rollout struct {
	SchemaVersion int           `json:"schema_version"`
	ID            string        `json:"id"`
	CreatedAt     time.Time     `json:"created_at"`
	Hosts         []RolloutHost `json:"hosts"`
}

type RolloutHost struct {
	Plan      string              `json:"plan_digest"`
	Host      string              `json:"host_id"`
	Canary    bool                `json:"canary"`
	State     string              `json:"state"`
	UpdatedAt time.Time           `json:"updated_at"`
	Result    *rolloutwire.Result `json:"verification,omitempty"`
}

type RolloutPreview struct {
	ID    string       `json:"id"`
	Plans []PlanRecord `json:"plans"`
}

// PreviewRollout reviews the exact ordered set without reserving or dispatching it.
func (a App) PreviewRollout(digests []string) (RolloutPreview, error) {
	if len(digests) == 0 || len(digests) > 32 {
		return RolloutPreview{}, errors.New("specify one canary and up to 31 subsequent approved plans")
	}
	result := RolloutPreview{ID: rolloutID(digests), Plans: make([]PlanRecord, 0, len(digests))}
	hosts, keys := map[string]bool{}, map[string]bool{}
	for _, digest := range digests {
		record, err := a.checkedRolloutPlan(digest)
		if err != nil {
			return RolloutPreview{}, err
		}
		id, key := record.Plan.Target.HostID, record.Plan.Execution.HostKey
		if hosts[id] || keys[key] {
			return RolloutPreview{}, errors.New("a rollout can contain only one plan per host and host key")
		}
		hosts[id], keys[key] = true, true
		result.Plans = append(result.Plans, record)
	}
	return result, nil
}

func executionRequest(record PlanRecord, operation string) rolloutwire.Request {
	plan := record.Plan
	pkg, _, _ := strings.Cut(plan.Package.Selector, ":")
	request := rolloutwire.Request{
		Version: 1, Operation: operation, Plan: record.Digest, ExpiresAt: plan.ExpiresAt,
		Change: rolloutwire.Change{
			Package: pkg, Architecture: plan.Package.Architecture,
			Installed: plan.Package.Installed, Candidate: plan.Package.Candidate,
		},
	}
	if spec := plan.Execution; spec != nil {
		request.Change.Artifact, request.Change.Service = spec.Artifact, spec.Service
	}
	return request
}

func (a App) StartRollout(ctx context.Context, digests []string, transport HostKeyPinner) (Rollout, error) {
	if len(digests) == 0 || len(digests) > 32 {
		return Rollout{}, errors.New("specify one canary and up to 31 subsequent approved plans")
	}
	job := Rollout{SchemaVersion: 1, ID: rolloutID(digests), CreatedAt: time.Now().UTC()}
	err := a.withRolloutController(func() error {
		preview, err := a.PreviewRollout(digests)
		if err != nil {
			return err
		}
		for i, record := range preview.Plans {
			job.Hosts = append(job.Hosts, RolloutHost{
				Host: record.Plan.Target.HostID, Plan: record.Digest, Canary: i == 0, State: "pending", UpdatedAt: job.CreatedAt,
			})
		}
		err = a.updateRollouts(func(jobs *[]Rollout) error {
			for _, existing := range *jobs {
				if existing.ID == job.ID {
					return ErrRolloutExists
				}
				for _, previous := range existing.Hosts {
					for _, next := range job.Hosts {
						if previous.Plan == next.Plan || (previous.Host == next.Host &&
							(previous.State == "dispatching" || previous.State == "unknown" || previous.State == "failed" || previous.State == "needs_reboot")) {
							return errors.New("a plan is already reserved or the host has an unresolved transaction")
						}
					}
				}
			}
			*jobs = append(*jobs, job)
			return nil
		})
		if err != nil {
			return err
		}
		return a.advanceRollout(ctx, &job, transport)
	})
	return job, err
}

func (a App) Rollouts() ([]Rollout, error) {
	var jobs []Rollout
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		jobs, err = loadRollouts(tx)
		return err
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		return nil, nil
	}
	return jobs, err
}

func (a App) ContinueRollout(ctx context.Context, id string, transport HostKeyPinner) (Rollout, error) {
	return a.runExistingRollout(ctx, id, transport, false)
}

func (a App) ReconcileRollout(ctx context.Context, id string, transport HostKeyPinner) (Rollout, error) {
	return a.runExistingRollout(ctx, id, transport, true)
}

func (a App) runExistingRollout(ctx context.Context, id string, transport HostKeyPinner, reconcile bool) (Rollout, error) {
	var job Rollout
	err := a.withRolloutController(func() error {
		var err error
		job, err = a.RolloutStatus(id)
		if err != nil {
			return err
		}
		if !reconcile {
			return a.advanceRollout(ctx, &job, transport)
		}
		for i, host := range job.Hosts {
			if host.State == "dispatching" || host.State == "unknown" {
				result, err := a.queryRolloutHost(ctx, host.Plan, transport)
				return a.recordRolloutResult(&job, i, result, err)
			}
		}
		return nil
	})
	return job, err
}

func (a App) advanceRollout(ctx context.Context, job *Rollout, transport HostKeyPinner) error {
	for i, step := range job.Hosts {
		switch step.State {
		case "verified":
			continue
		case "unknown", "dispatching":
			return ErrRolloutPaused
		case "failed", "denied", "needs_reboot":
			return ErrRolloutFailed
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		record, err := a.checkedRolloutPlan(step.Plan)
		if err != nil {
			return err
		}
		plan := record.Plan
		if i > 0 {
			// Recheck the last verified host before committing another dispatch.
			previous := job.Hosts[i-1]
			result, err := a.queryRolloutHost(ctx, previous.Plan, transport)
			if errors.Is(err, ErrPlanDrift) || errors.Is(err, ErrNoHost) {
				return err
			}
			if err := a.recordRolloutResult(job, i-1, result, err); err != nil {
				return err
			}
		}
		pinned, err := transport.PinHostKey(plan.Execution.HostKey)
		if err != nil {
			return err
		}
		pkg, err := inspectUpgrade(ctx, plan.Target, plan.Package.Selector, plan.SecurityOnly, pinned)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(pkg, plan.Package) {
			return ErrPlanDrift
		}
		if err := verifyPlanFix(ctx, plan, pinned); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := record.checkTime(time.Now().UTC()); err != nil {
			return err
		}
		if err := a.setRolloutHost(job, i, "dispatching", nil); err != nil {
			return err
		}
		result, err := pinned.RunAPTTransaction(ctx, plan.Target.Destination, plan.Target.Bastion, executionRequest(record, "apply"))
		if err := a.recordRolloutResult(job, i, result, err); err != nil {
			return err
		}
	}
	return nil
}

func (a App) queryRolloutHost(ctx context.Context, digest string, transport HostKeyPinner) (rolloutwire.Result, error) {
	rec, err := a.Plan(digest)
	if err != nil {
		return rolloutwire.Result{}, err
	}
	plan := rec.Plan
	if plan.Execution == nil {
		return rolloutwire.Result{}, ErrRolloutApproval
	}
	host, err := a.Host(plan.Target.HostID)
	if err != nil {
		return rolloutwire.Result{}, err
	}
	if host.Destination != plan.Target.Destination || host.Bastion != plan.Target.Bastion {
		return rolloutwire.Result{}, ErrPlanDrift
	}
	pinned, err := transport.PinHostKey(plan.Execution.HostKey)
	if err != nil {
		return rolloutwire.Result{}, err
	}
	return pinned.RunAPTTransaction(ctx, plan.Target.Destination, plan.Target.Bastion, executionRequest(rec, "status"))
}

func (a App) recordRolloutResult(job *Rollout, index int, result rolloutwire.Result, err error) error {
	if err != nil || !result.Valid(job.Hosts[index].Plan) {
		if saveErr := a.setRolloutHost(job, index, "unknown", nil); saveErr != nil {
			return saveErr
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRolloutPaused, err)
		}
		return ErrRolloutPaused
	}
	if err := a.setRolloutHost(job, index, result.Status, &result); err != nil {
		return err
	}
	switch result.Status {
	case "verified":
		return nil
	case "unknown":
		return ErrRolloutPaused
	default:
		return ErrRolloutFailed
	}
}

func (a App) checkedRolloutPlan(digest string) (PlanRecord, error) {
	rec, err := a.Plan(digest)
	if err != nil {
		return PlanRecord{}, err
	}
	if rec.Approval == nil || rec.Plan.Execution == nil || !executionRequest(rec, "apply").Valid() ||
		rolloutwire.ValidateHostKey(rec.Plan.Execution.HostKey) != nil {
		return PlanRecord{}, ErrRolloutApproval
	}
	if err := rec.checkTime(time.Now().UTC()); err != nil {
		return PlanRecord{}, err
	}
	host, err := a.Host(rec.Plan.Target.HostID)
	if err != nil {
		return PlanRecord{}, err
	}
	if host.Destination != rec.Plan.Target.Destination || host.Bastion != rec.Plan.Target.Bastion {
		return PlanRecord{}, ErrPlanDrift
	}
	return rec, nil
}

func rolloutID(digests []string) string {
	sum := sha256.Sum256([]byte(strings.Join(digests, "\n")))
	return hex.EncodeToString(sum[:])
}

func (a App) withRolloutController(run func() error) error {
	return a.rolloutController().WithLock(true, func(local.Tx) error { return run() })
}

func (a App) rolloutController() local.Store {
	return local.Store(filepath.Join(string(a.StateDir), "rollout-controller"))
}

func (a App) RolloutStatus(id string) (Rollout, error) {
	if !rolloutwire.ValidDigest(id) {
		return Rollout{}, ErrPlanDigest
	}
	var job Rollout
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		jobs, err := loadRollouts(tx)
		if err != nil {
			return err
		}
		for _, candidate := range jobs {
			if candidate.ID == id {
				job = candidate
				return nil
			}
		}
		return ErrRolloutMissing
	})
	return job, err
}

func loadRollouts(tx local.Tx) ([]Rollout, error) {
	data, err := tx.Read(rolloutFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var jobs []Rollout
	if err := json.Unmarshal(data, &jobs); err != nil || jobs == nil {
		return nil, ErrCorrupt
	}
	for _, job := range jobs {
		if job.SchemaVersion != 1 || len(job.Hosts) == 0 || len(job.Hosts) > 32 || job.CreatedAt.IsZero() {
			return nil, ErrCorrupt
		}
		var digests []string
		for i, step := range job.Hosts {
			if !rolloutwire.ValidDigest(step.Plan) || step.Canary != (i == 0) {
				return nil, ErrCorrupt
			}
			digests = append(digests, step.Plan)
			switch step.State {
			case "pending", "dispatching":
				if step.Result != nil {
					return nil, ErrCorrupt
				}
			case "verified", "failed", "denied", "needs_reboot":
				if step.Result == nil || step.Result.Status != step.State || !step.Result.Valid(step.Plan) {
					return nil, ErrCorrupt
				}
			case "unknown":
				if step.Result != nil && (step.Result.Status != "unknown" || !step.Result.Valid(step.Plan)) {
					return nil, ErrCorrupt
				}
			default:
				return nil, ErrCorrupt
			}
		}
		if rolloutID(digests) != job.ID {
			return nil, ErrCorrupt
		}
	}
	return jobs, nil
}

func (a App) updateRollouts(update func(*[]Rollout) error) error {
	return a.StateDir.WithLock(true, func(tx local.Tx) error {
		jobs, err := loadRollouts(tx)
		if err != nil {
			return err
		}
		if err := update(&jobs); err != nil {
			return err
		}
		return write(tx, rolloutFile, jobs)
	})
}

func (a App) setRolloutHost(job *Rollout, index int, status string, result *rolloutwire.Result) error {
	return a.updateRollouts(func(jobs *[]Rollout) error {
		for i, candidate := range *jobs {
			if candidate.ID == job.ID {
				step := &candidate.Hosts[index]
				step.State, step.UpdatedAt, step.Result = status, time.Now().UTC(), result
				(*jobs)[i] = candidate
				*job = candidate
				return nil
			}
		}
		return ErrRolloutMissing
	})
}
