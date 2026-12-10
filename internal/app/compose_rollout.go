package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const composeRolloutFile = "compose-rollouts.json"

var (
	ErrComposeApproval       = errors.New("Compose rollout requires an approved plan with a rendered model fingerprint")
	ErrComposeRolloutExists  = errors.New("Compose plan was already dispatched or the project has an unresolved rollout")
	ErrComposeRolloutMissing = errors.New("Compose rollout record not found")
	ErrComposeRolloutUnknown = errors.New("Compose outcome is unresolved; reconcile it before further changes")
	ErrComposeRolloutHealth  = errors.New("Compose replacement did not pass health verification; review status before rollback")
	ErrComposeRollback       = errors.New("rollback requires the recorded candidate container to remain the active Compose service")
)

type ComposeExecutionTransport interface {
	ComposeDockerInspector
	ComposeModelInspector
	RunComposeTransaction(context.Context, string, string, discovery.ComposeTransaction) (discovery.ComposeRuntime, error)
}

type ComposeRollout struct {
	PlanDigest          string                    `json:"plan_digest"`
	Target              PlanTarget                `json:"target"`
	Project             string                    `json:"project"`
	Service             string                    `json:"service"`
	State               string                    `json:"state"`
	Operation           string                    `json:"operation"`
	CreatedAt           time.Time                 `json:"created_at"`
	UpdatedAt           time.Time                 `json:"updated_at"`
	RollbackSourceID    string                    `json:"rollback_source_id,omitempty"`
	RollbackOperatorUID *int                      `json:"rollback_operator_uid,omitempty"`
	Observation         *discovery.ComposeRuntime `json:"observation,omitempty"`
}

type composeRollouts struct {
	SchemaVersion int              `json:"schema_version"`
	Entries       []ComposeRollout `json:"entries"`
}

func (a App) StartComposeRollout(ctx context.Context, digest string, transport ComposeExecutionTransport, resolver registry.Resolver) (ComposeRollout, error) {
	var job ComposeRollout
	err := a.withComposeController(func() error {
		record, err := a.ComposePlan(digest)
		if err != nil {
			return err
		}
		evidence := record.Plan.Evidence
		if record.Approval == nil || evidence.ModelSHA256 == "" {
			return ErrComposeApproval
		}
		if err := record.checkTime(time.Now().UTC()); err != nil {
			return err
		}
		current, err := a.collectComposePlanEvidence(ctx, evidence.Target.HostID, evidence.Project.Name, evidence.ContainerID,
			evidence.CandidateImage, transport, resolver, &evidence)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(evidence, current) {
			return ErrComposePlanDrift
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := record.checkTime(now); err != nil {
			return err
		}
		job = ComposeRollout{PlanDigest: digest, Target: evidence.Target, Project: evidence.Project.Name, Service: evidence.Service,
			State: "dispatching", Operation: "apply", CreatedAt: now, UpdatedAt: now}
		if err := a.updateComposeRollouts(func(jobs *[]ComposeRollout) error {
			for _, previous := range *jobs {
				if previous.PlanDigest == digest || (sameComposeProject(previous, job) && unresolvedComposeState(previous.State)) {
					return ErrComposeRolloutExists
				}
			}
			*jobs = append(*jobs, job)
			return nil
		}); err != nil {
			return err
		}
		request := composeRequest(evidence)
		request.Operation, request.ExpiresAt = "apply", record.Plan.ExpiresAt
		request.SourceID, request.SourceConfig = evidence.ContainerID, evidence.sourceImageID()
		request.Image, request.Config = evidence.CandidateImage, evidence.Candidate.ConfigDigest
		return a.dispatchCompose(ctx, &job, evidence, request, transport)
	})
	return job, err
}

func (a App) ComposeRolloutStatus(digest string) (ComposeRollout, error) {
	if !planDigestPattern.MatchString(digest) {
		return ComposeRollout{}, ErrPlanDigest
	}
	var job ComposeRollout
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		records, err := readComposeRollouts(tx)
		if err != nil {
			return err
		}
		for _, entry := range records.Entries {
			if entry.PlanDigest == digest {
				job = entry
				return nil
			}
		}
		return ErrComposeRolloutMissing
	})
	return job, err
}

func (a App) ComposeRollouts() ([]ComposeRollout, error) {
	var jobs []ComposeRollout
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		result, err := readComposeRollouts(tx)
		jobs = result.Entries
		return err
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		return nil, nil
	}
	return jobs, err
}

func (a App) ReconcileComposeRollout(ctx context.Context, digest string, transport ComposeExecutionTransport) (ComposeRollout, error) {
	var job ComposeRollout
	err := a.withComposeController(func() error {
		record, saved, err := a.checkComposeJob(digest)
		job = saved
		if err != nil {
			return err
		}
		if job.State != "dispatching" && job.State != "unknown" && job.State != "unhealthy" {
			return nil
		}
		evidence := record.Plan.Evidence
		request := composeRequest(evidence)
		request.Operation = "status"
		result, err := transport.RunComposeTransaction(ctx, job.Target.Destination, job.Target.Bastion, request)
		return a.recordComposeResult(&job, evidence, result, err, true)
	})
	return job, err
}

func (a App) RollbackComposeRollout(ctx context.Context, digest string, transport ComposeExecutionTransport) (ComposeRollout, error) {
	var job ComposeRollout
	err := a.withComposeController(func() error {
		record, saved, err := a.checkComposeJob(digest)
		job = saved
		if err != nil {
			return err
		}
		if job.Observation == nil ||
			(job.Operation == "apply" && job.State != "verified" && job.State != "unhealthy") ||
			(job.Operation == "rollback" && job.State != "unchanged") {
			return ErrComposeRollback
		}
		evidence := record.Plan.Evidence
		request := composeRequest(evidence)
		request.Operation = "status"
		result, err := transport.RunComposeTransaction(ctx, job.Target.Destination, job.Target.Bastion, request)
		if err != nil {
			return err
		}
		if !isComposeImage(result, evidence.CandidateImage, evidence.Candidate.ConfigDigest, request.Registration) ||
			result.ID != job.Observation.ID {
			return ErrComposeRollback
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		uid := os.Geteuid()
		job.Operation, job.State, job.RollbackOperatorUID = "rollback", "dispatching", &uid
		// Keep the candidate ID so reconciliation can distinguish a request
		// that did not replace it from a newly observed container.
		job.Observation, job.RollbackSourceID = &result, result.ID
		if err := a.saveComposeJob(&job); err != nil {
			return err
		}
		request.Operation = "rollback"
		request.SourceID, request.SourceConfig, request.SourceImage = result.ID, evidence.Candidate.ConfigDigest, evidence.CandidateImage
		request.Image, request.Config = evidence.PreviousImage, evidence.PreviousConfigDigest
		return a.dispatchCompose(ctx, &job, evidence, request, transport)
	})
	return job, err
}

func (a App) checkComposeJob(digest string) (ComposePlanRecord, ComposeRollout, error) {
	job, err := a.ComposeRolloutStatus(digest)
	if err != nil {
		return ComposePlanRecord{}, job, err
	}
	record, err := a.ComposePlan(digest)
	if err != nil {
		return record, job, err
	}
	evidence := record.Plan.Evidence
	if record.Approval == nil || evidence.ModelSHA256 == "" || evidence.Target != job.Target ||
		evidence.Project.Name != job.Project || evidence.Service != job.Service {
		return record, job, ErrCorrupt
	}
	host, err := a.Host(job.Target.HostID)
	if err != nil {
		return record, job, err
	}
	projects, err := a.ComposeProjects()
	if err != nil {
		return record, job, err
	}
	i, found := slices.BinarySearchFunc(projects.Projects, evidence.Project, compareProjects)
	if host.Destination != job.Target.Destination || host.Bastion != job.Target.Bastion ||
		!found || !reflect.DeepEqual(projects.Projects[i], evidence.Project) {
		return record, job, ErrComposePlanDrift
	}
	err = a.StateDir.WithLock(false, func(tx local.Tx) error {
		records, err := readComposeRollouts(tx)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(records.Entries, func(entry ComposeRollout) bool {
			return entry.PlanDigest == job.PlanDigest
		})
		if index < 0 {
			return ErrComposeRolloutMissing
		}
		for _, entry := range records.Entries[index+1:] {
			if sameComposeProject(entry, job) && (entry.Service == job.Service || unresolvedComposeState(entry.State)) {
				return ErrComposeRolloutExists
			}
		}
		return nil
	})
	return record, job, err
}

func (a App) dispatchCompose(ctx context.Context, job *ComposeRollout, evidence ComposePlanEvidence, request discovery.ComposeTransaction, transport ComposeExecutionTransport) error {
	result, err := transport.RunComposeTransaction(ctx, job.Target.Destination, job.Target.Bastion, request)
	return a.recordComposeResult(job, evidence, result, err, false)
}

func (a App) recordComposeResult(job *ComposeRollout, evidence ComposePlanEvidence, result discovery.ComposeRuntime, transportErr error, reconcile bool) error {
	registration := composeRegistration(evidence.Project)
	matches := isComposeImage(result, evidence.CandidateImage, evidence.Candidate.ConfigDigest, registration) && result.ID != evidence.ContainerID
	unchanged := result.ID == evidence.ContainerID && result.Config == evidence.sourceImageID() &&
		result.State == "running" && result.Health == "healthy"
	verified := "verified"
	if job.Operation == "rollback" {
		matches = isComposeImage(result, evidence.PreviousImage, evidence.PreviousConfigDigest, registration) &&
			result.ID != evidence.ContainerID && result.ID != job.RollbackSourceID
		unchanged = result.ID == job.RollbackSourceID &&
			isComposeImage(result, evidence.CandidateImage, evidence.Candidate.ConfigDigest, registration)
		verified = "rolled_back"
	}
	state := "unknown"
	var operationErr error = ErrComposeRolloutUnknown
	switch {
	case transportErr != nil:
	case matches && result.State == "running" && result.Health == "healthy" && (reconcile || result.Outcome == "applied"):
		state, operationErr = verified, nil
	case matches:
		state, operationErr = "unhealthy", ErrComposeRolloutHealth
	case unchanged && reconcile:
		state, operationErr = "unchanged", nil
	}
	job.State = state
	if transportErr == nil {
		job.Observation = &result
	}
	if err := a.saveComposeJob(job); err != nil {
		return err
	}
	return errors.Join(operationErr, transportErr)
}

func isComposeImage(result discovery.ComposeRuntime, image, config, registration string) bool {
	return planDigestPattern.MatchString(result.ID) && result.Image == image &&
		discovery.MatchesPinnedDockerImage(image, config, result.Config, result.Manifest) && result.Registration == registration
}

func unresolvedComposeState(state string) bool {
	return state == "dispatching" || state == "unknown" || state == "unhealthy"
}

func sameComposeProject(a, b ComposeRollout) bool {
	_, destinationA := target.SplitDestination(a.Target.Destination)
	_, destinationB := target.SplitDestination(b.Target.Destination)
	_, bastionA := target.SplitDestination(a.Target.Bastion)
	_, bastionB := target.SplitDestination(b.Target.Bastion)
	return strings.EqualFold(destinationA, destinationB) && strings.EqualFold(bastionA, bastionB) && a.Project == b.Project
}

func (a App) withComposeController(run func() error) error {
	return a.composeController().WithLock(true, func(local.Tx) error { return run() })
}

func (a App) composeController() local.Store {
	return local.Store(filepath.Join(string(a.StateDir), "compose-controller"))
}

func (a App) saveComposeJob(job *ComposeRollout) error {
	now := time.Now().UTC()
	if now.Before(job.UpdatedAt) {
		return ErrPlanExpired
	}
	job.UpdatedAt = now
	return a.updateComposeRollouts(func(jobs *[]ComposeRollout) error {
		for i, existing := range *jobs {
			if existing.PlanDigest == job.PlanDigest {
				(*jobs)[i] = *job
				return nil
			}
		}
		return ErrComposeRolloutMissing
	})
}

func (a App) updateComposeRollouts(update func(*[]ComposeRollout) error) error {
	return a.StateDir.WithLock(true, func(tx local.Tx) error {
		data, err := readComposeRollouts(tx)
		if err != nil {
			return err
		}
		if err := update(&data.Entries); err != nil {
			return err
		}
		raw, err := json.Marshal(data)
		if err != nil {
			return err
		}
		return tx.ReplaceLimit(composeRolloutFile, raw, local.MaxSnapshotSize)
	})
}

func readComposeRollouts(tx local.Tx) (composeRollouts, error) {
	raw, err := tx.ReadLimit(composeRolloutFile, local.MaxSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return composeRollouts{SchemaVersion: 1, Entries: []ComposeRollout{}}, nil
	}
	if err != nil {
		return composeRollouts{}, err
	}
	var data composeRollouts
	if json.Unmarshal(raw, &data) != nil || data.Entries == nil {
		return composeRollouts{}, ErrCorrupt
	}
	if data.SchemaVersion != 1 {
		return composeRollouts{}, ErrVersion
	}
	canonical, err := json.Marshal(data)
	if err != nil || !bytes.Equal(raw, canonical) {
		return composeRollouts{}, ErrCorrupt
	}
	seen := make(map[string]bool, len(data.Entries))
	for _, job := range data.Entries {
		if seen[job.PlanDigest] || !validComposeJob(job) {
			return composeRollouts{}, ErrCorrupt
		}
		seen[job.PlanDigest] = true
	}
	return data, nil
}

func validComposeJob(job ComposeRollout) bool {
	target := job.Target
	if !planDigestPattern.MatchString(job.PlanDigest) ||
		(Host{ID: target.HostID, Destination: target.Destination, Bastion: target.Bastion}).validate() != nil ||
		!projectName.MatchString(job.Project) || !composeServicePattern.MatchString(job.Service) ||
		job.CreatedAt.IsZero() || job.UpdatedAt.Before(job.CreatedAt) ||
		(job.Operation != "apply" && job.Operation != "rollback") ||
		(job.Operation == "apply" && (job.RollbackOperatorUID != nil || job.RollbackSourceID != "")) ||
		(job.Operation == "rollback" && (job.RollbackOperatorUID == nil || *job.RollbackOperatorUID < 0 || !planDigestPattern.MatchString(job.RollbackSourceID) || job.Observation == nil)) {
		return false
	}
	switch job.State {
	case "unknown", "dispatching", "unchanged", "unhealthy":
		return true
	case "verified":
		return job.Operation == "apply" && job.Observation != nil
	case "rolled_back":
		return job.Operation == "rollback"
	default:
		return false
	}
}
