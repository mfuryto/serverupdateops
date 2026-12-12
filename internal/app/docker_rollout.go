package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const dockerUpdateFile = "docker-updates.json"

var (
	ErrDockerUpdateApproval = errors.New("Docker update requires an approved, unexpired plan")
	ErrDockerUpdateDrift    = errors.New("Docker container or its configuration changed since review")
	ErrDockerUpdatePending  = errors.New("Docker update was already dispatched or this container needs reconciliation")
	ErrDockerUpdateUnknown  = errors.New("Docker outcome is unresolved. Check the running container before taking further action")
	ErrDockerUpdateRestored = errors.New("replacement did not pass verification. The original container was restored")
)

type DockerUpdateTransport interface {
	InspectDockerPinned(context.Context, string, string, string) (discovery.DockerSnapshot, error)
	RunDockerUpdate(context.Context, string, string, string, discovery.DockerUpdateRequest) (discovery.DockerUpdateRuntime, error)
}

type DockerUpdatePlan struct {
	SchemaVersion int                           `json:"schema_version"`
	Target        PlanTarget                    `json:"target"`
	HostKey       string                        `json:"host_key"`
	Baseline      discovery.DockerUpdateRuntime `json:"baseline"`
	Candidate     registry.Resolved             `json:"candidate"`
	CandidateRef  string                        `json:"candidate_image"`
	Tracking      string                        `json:"tracking_image"`
	CreatedAt     time.Time                     `json:"created_at"`
	ExpiresAt     time.Time                     `json:"expires_at"`
}

type DockerUpdateRecord struct {
	Digest      string                         `json:"digest"`
	Plan        DockerUpdatePlan               `json:"plan"`
	Approval    *PlanApproval                  `json:"approval,omitempty"`
	State       string                         `json:"state"`
	Observation *discovery.DockerUpdateRuntime `json:"observation,omitempty"`
}

func (a App) CreateDockerUpdate(ctx context.Context, target PlanTarget, container, image, tracking, key string, transport DockerUpdateTransport, resolver registry.Resolver) (DockerUpdateRecord, error) {
	var record DockerUpdateRecord
	err := a.withComposeController(func() error {
		if err := a.checkDockerRoute(target); err != nil {
			return err
		}
		ref, err := registry.ParseReference(image)
		track, trackErr := registry.ParseReference(tracking)
		if err != nil || trackErr != nil || !registry.ValidDigest(ref.Selector) || !sameRepository(ref, track) ||
			!rolloutwire.ValidDigest(container) || rolloutwire.ValidateHostKey(key) != nil {
			return discovery.ErrDockerUpdate
		}
		snapshot, err := transport.InspectDockerPinned(ctx, target.Destination, target.Bastion, key)
		if err != nil {
			return err
		}
		observed, err := findContainer(snapshot, container)
		if err != nil || observed.ID != container || observed.ComposeProject != "" || !discovery.DockerReadyForUpdate(observed.State, observed.Health) {
			return discovery.ErrDockerUpdate
		}
		normalized, err := registry.DockerReference(observed.ImageReference)
		current, parseErr := registry.ParseReference(normalized)
		if err != nil || parseErr != nil || !sameRepository(ref, current) {
			return registry.ErrReference
		}
		baseline, err := transport.RunDockerUpdate(ctx, target.Destination, target.Bastion, key, discovery.DockerUpdateRequest{
			Operation: "plan", Name: observed.Name, OldID: observed.ID, OldConfig: observed.ImageID,
		})
		if err != nil {
			return err
		}
		if baseline.ID != observed.ID || baseline.Image != observed.ImageReference || baseline.Config != observed.ImageID ||
			!discovery.DockerReadyForUpdate(baseline.State, baseline.Health) || discovery.DockerHealthcheckAbsent(baseline.Health) != discovery.DockerHealthcheckAbsent(observed.Health) {
			return ErrDockerUpdateDrift
		}
		var platform registry.Platform
		for _, localImage := range snapshot.Images {
			if localImage.ID == baseline.Config && localImage.MetadataStatus == "observed" {
				platform = registry.Platform{OS: localImage.OS, Architecture: localImage.Architecture, Variant: localImage.Variant}
			}
		}
		if platform.OS != "linux" || platform.Architecture == "" {
			return ErrDockerPlatform
		}
		resolved, err := resolver.Resolve(ctx, ref, platform)
		if err != nil {
			return err
		}
		if resolved.ReferenceDigest != ref.Selector || resolved.ManifestDigest != ref.Selector ||
			!registry.ValidDigest(resolved.ConfigDigest) || matchesObservedImage(observed, resolved) ||
			resolved.Platform.OS != platform.OS || resolved.Platform.Architecture != platform.Architecture ||
			(platform.Variant != "" && resolved.Platform.Variant != platform.Variant) {
			return discovery.ErrDockerUpdate
		}
		if !registry.ValidDigest(track.Selector) {
			tag, err := resolver.Resolve(ctx, track, platform)
			if err != nil {
				return err
			}
			if tag.ManifestDigest != resolved.ManifestDigest || tag.ConfigDigest != resolved.ConfigDigest {
				return ErrDockerUpdateDrift
			}
		} else if track.Selector != ref.Selector {
			return ErrDockerUpdateDrift
		}
		now := time.Now().UTC()
		record.Plan = DockerUpdatePlan{planSchema, target, key, baseline, resolved, image, tracking, now, now.Add(planLifetime)}
		record.Digest, err = digestPlan(record.Plan)
		if err != nil {
			return err
		}
		record.State = "draft"
		return a.updateDockerRecords(func(records *[]DockerUpdateRecord) error {
			for _, previous := range *records {
				if previous.Digest == record.Digest {
					record = previous
					return nil
				}
				if sameDockerTarget(record, previous) && unresolvedDockerUpdate(previous.State) {
					return ErrDockerUpdatePending
				}
			}
			*records = append(*records, record)
			return nil
		})
	})
	return record, err
}

func sameRepository(a, b registry.Reference) bool {
	return a.Registry == b.Registry && a.Repository == b.Repository
}

func (a App) checkDockerRoute(target PlanTarget) error {
	host, err := a.Host(target.HostID)
	if err != nil {
		return err
	}
	if host.PlanTarget() != target {
		return ErrHostEdited
	}
	return nil
}

func (a App) DockerUpdates() ([]DockerUpdateRecord, error) {
	var records []DockerUpdateRecord
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		records, err = readDockerUpdates(tx)
		return err
	})
	if errors.Is(err, os.ErrNotExist) {
		return []DockerUpdateRecord{}, nil
	}
	return records, err
}

func (a App) DockerUpdate(digest string) (DockerUpdateRecord, error) {
	if !rolloutwire.ValidDigest(digest) {
		return DockerUpdateRecord{}, ErrPlanDigest
	}
	records, err := a.DockerUpdates()
	if err != nil {
		return DockerUpdateRecord{}, err
	}
	for _, record := range records {
		if record.Digest == digest {
			return record, nil
		}
	}
	return DockerUpdateRecord{}, os.ErrNotExist
}

func (a App) ManageDockerUpdate(ctx context.Context, digest, action string, transport DockerUpdateTransport) (DockerUpdateRecord, error) {
	var record DockerUpdateRecord
	err := a.withComposeController(func() error {
		var err error
		record, err = a.DockerUpdate(digest)
		if err != nil {
			return err
		}
		plan := record.Plan
		if err := a.checkDockerRoute(plan.Target); err != nil {
			return err
		}
		request := discovery.DockerUpdateRequest{Name: plan.Baseline.Name, OldID: plan.Baseline.ID, OldConfig: plan.Baseline.Config}
		now := time.Now().UTC()
		switch action {
		case "approve", "start":
			if now.Before(plan.CreatedAt) || !now.Before(plan.ExpiresAt) {
				return ErrPlanExpired
			}
			if action == "approve" && record.State == "approved" {
				return nil
			}
			if action == "approve" && record.State != "draft" {
				return ErrDockerUpdatePending
			}
			if action == "start" && record.State != "approved" {
				return ErrDockerUpdateApproval
			}
			request.Operation = "plan"
			current, err := transport.RunDockerUpdate(ctx, plan.Target.Destination, plan.Target.Bastion, plan.HostKey, request)
			if err != nil {
				return err
			}
			if !sameDockerNetwork(plan.Baseline, current) {
				return ErrDockerUpdateDrift
			}
			current.Networks, current.NetworkDigest = plan.Baseline.Networks, plan.Baseline.NetworkDigest
			if current != plan.Baseline {
				return ErrDockerUpdateDrift
			}
			now = time.Now().UTC()
			if err := ctx.Err(); err != nil {
				return err
			}
			if now.Before(plan.CreatedAt) || !now.Before(plan.ExpiresAt) {
				return ErrPlanExpired
			}
			if action == "approve" {
				record.Approval = &PlanApproval{PlanDigest: digest, OperatorUID: os.Geteuid(), ApprovedAt: now, ExpiresAt: plan.ExpiresAt}
				record.State = "approved"
				return a.saveDockerUpdate(record, false)
			}
			if now.Before(record.Approval.ApprovedAt) {
				return ErrPlanExpired
			}
			record.State = "dispatching"
			if err := a.saveDockerUpdate(record, true); err != nil {
				return err
			}
			request.Operation, request.Plan, request.ExpiresAt = "apply", digest, plan.ExpiresAt
			request.Fingerprint, request.Image, request.Config, request.Tracking = plan.Baseline.Fingerprint, plan.CandidateRef, plan.Candidate.ConfigDigest, plan.Tracking
			request.NetworkDigest = plan.Baseline.NetworkDigest
		case "reconcile":
			if !unresolvedDockerUpdate(record.State) {
				return nil
			}
			request.Operation, request.Plan = "status", digest
		default:
			return discovery.ErrDockerUpdate
		}
		result, err := transport.RunDockerUpdate(ctx, plan.Target.Destination, plan.Target.Bastion, plan.HostKey, request)
		return a.finishDockerUpdate(&record, result, err, action == "reconcile")
	})
	return record, err
}

func (a App) finishDockerUpdate(record *DockerUpdateRecord, result discovery.DockerUpdateRuntime, err error, reconcile bool) error {
	p := record.Plan
	ready := err == nil && result.Valid() && result.Name == p.Baseline.Name &&
		(discovery.DockerHealthcheckAbsent(p.Baseline.Health) || result.Health == "healthy") &&
		discovery.DockerReadyForUpdate(result.State, result.Health) && result.Fingerprint == p.Baseline.Fingerprint && sameDockerNetwork(p.Baseline, result)
	var outcome error = ErrDockerUpdateUnknown
	var diagnostic discovery.DockerUpdateDiagnostic
	var agentErr discovery.AgentError
	if errors.As(err, &diagnostic) || errors.As(err, &agentErr) {
		outcome = errors.Join(outcome, err)
	}
	record.State, record.Observation = "unknown", nil
	if err == nil && result.Valid() {
		record.Observation = &result
	}
	if ready && result.ID != p.Baseline.ID && result.Image == p.CandidateRef &&
		discovery.MatchesPinnedDockerImage(p.CandidateRef, p.Candidate.ConfigDigest, result.Config, result.Manifest) &&
		result.Plan == record.Digest && result.Retained && (reconcile || result.Outcome == "applied") {
		record.State, outcome = "verified", nil
	} else if ready && result.ID == p.Baseline.ID && result.Config == p.Baseline.Config &&
		result.Image == p.Baseline.Image && (reconcile || result.Outcome == "restored") {
		if reconcile {
			record.State, outcome = "original_active", nil
		} else {
			record.State, outcome = "restored", ErrDockerUpdateRestored
		}
	}
	if err := a.saveDockerUpdate(*record, false); err != nil {
		return err
	}
	return outcome
}

func sameDockerNetwork(baseline, observed discovery.DockerUpdateRuntime) bool {
	if baseline.NetworkDigest == "" {
		// Older plans could only cover the default bridge.
		return observed.Networks == "" || observed.Networks == "bridge"
	}
	return baseline.Networks == observed.Networks && baseline.NetworkDigest == observed.NetworkDigest
}

func sameDockerTarget(a, b DockerUpdateRecord) bool {
	return a.Plan.Target.HostID == b.Plan.Target.HostID && a.Plan.Baseline.Name == b.Plan.Baseline.Name
}

func unresolvedDockerUpdate(state string) bool {
	return state == "dispatching" || state == "unknown"
}

func (a App) saveDockerUpdate(record DockerUpdateRecord, reserve bool) error {
	return a.updateDockerRecords(func(records *[]DockerUpdateRecord) error {
		index := -1
		for i, other := range *records {
			if other.Digest == record.Digest {
				index = i
			} else if reserve && sameDockerTarget(record, other) && unresolvedDockerUpdate(other.State) {
				return ErrDockerUpdatePending
			}
		}
		if index == -1 {
			return os.ErrNotExist
		}
		(*records)[index] = record
		return nil
	})
}

func (a App) updateDockerRecords(change func(*[]DockerUpdateRecord) error) error {
	return a.StateDir.WithLock(true, func(tx local.Tx) error {
		records, err := readDockerUpdates(tx)
		if err != nil {
			return err
		}
		if err := change(&records); err != nil {
			return err
		}
		data, err := json.Marshal(records)
		if err != nil {
			return err
		}
		return tx.ReplaceLimit(dockerUpdateFile, data, local.MaxSnapshotSize)
	})
}

func readDockerUpdates(tx local.Tx) ([]DockerUpdateRecord, error) {
	data, err := tx.ReadLimit(dockerUpdateFile, local.MaxSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return []DockerUpdateRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	var records []DockerUpdateRecord
	if json.Unmarshal(data, &records) != nil || records == nil {
		return nil, ErrCorrupt
	}
	seen := map[string]bool{}
	for _, record := range records {
		p := record.Plan
		digest, err := digestPlan(p)
		if err != nil || digest != record.Digest || seen[digest] || p.SchemaVersion != planSchema ||
			p.CreatedAt.IsZero() || !p.ExpiresAt.Equal(p.CreatedAt.Add(planLifetime)) || !p.Baseline.Valid() ||
			p.Baseline.Outcome != "eligible" || rolloutwire.ValidateHostKey(p.HostKey) != nil {
			return nil, ErrCorrupt
		}
		seen[digest] = true
		switch record.State {
		case "draft":
			if record.Approval != nil || record.Observation != nil {
				return nil, ErrCorrupt
			}
			continue
		case "approved", "dispatching", "unknown", "verified", "restored", "original_active":
		default:
			return nil, ErrCorrupt
		}
		approval := record.Approval
		if approval == nil || approval.PlanDigest != digest || approval.OperatorUID < 0 ||
			approval.ApprovedAt.Before(p.CreatedAt) || !approval.ApprovedAt.Before(p.ExpiresAt) ||
			!approval.ExpiresAt.Equal(p.ExpiresAt) || (record.Observation != nil && !record.Observation.Valid()) {
			return nil, ErrCorrupt
		}
	}
	return records, nil
}
