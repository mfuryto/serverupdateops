package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"regexp"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
)

const composePlanAction = "compose_image_update"

var (
	composeServicePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	ErrComposePinnedImage = errors.New("Compose plans require an explicit platform manifest digest")
	ErrComposeBaseline    = errors.New("Compose plans require one running service container with a verified previous manifest and a passing health check when configured")
	ErrComposeNoChange    = errors.New("candidate image is already represented by the running container")
	ErrComposePlanDrift   = errors.New("Compose plan evidence changed; create a new plan")
)

type ComposePlan struct {
	SchemaVersion int                 `json:"schema_version"`
	Action        string              `json:"action"`
	CreatedAt     time.Time           `json:"created_at"`
	ExpiresAt     time.Time           `json:"expires_at"`
	Evidence      ComposePlanEvidence `json:"evidence"`
}

type ComposePlanEvidence struct {
	Target               PlanTarget        `json:"target"`
	Project              ComposeProject    `json:"registered_project"`
	Service              string            `json:"service"`
	ContainerID          string            `json:"container_id"`
	PreviousImage        string            `json:"previous_image"`
	PreviousConfigDigest string            `json:"previous_config_digest"`
	PreviousImageID      string            `json:"previous_image_id,omitempty"`
	CandidateImage       string            `json:"candidate_image"`
	Candidate            registry.Resolved `json:"candidate"`
	AllowNoHealthcheck   bool              `json:"allow_no_healthcheck,omitempty"`
	ModelSHA256          string            `json:"model_sha256,omitempty"`
}

type ComposeModelInspector interface {
	InspectComposeModel(context.Context, string, string, discovery.ComposeTransaction) (string, error)
}

type ComposePlanRecord struct {
	Digest   string        `json:"digest"`
	Plan     ComposePlan   `json:"plan"`
	Approval *PlanApproval `json:"approval,omitempty"`
}

func (a App) CreateComposePlan(ctx context.Context, id, project, container, image string, transport ComposeDockerInspector, resolver registry.Resolver) (ComposePlanRecord, error) {
	started := time.Now().UTC()
	evidence, err := a.collectComposePlanEvidence(ctx, id, project, container, image, transport, resolver, nil)
	if err != nil {
		return ComposePlanRecord{}, err
	}
	plan := ComposePlan{planSchema, composePlanAction, started, started.Add(planLifetime), evidence}
	digest, err := digestPlan(plan)
	if err != nil {
		return ComposePlanRecord{}, err
	}
	record := ComposePlanRecord{Digest: digest, Plan: plan}
	err = a.StateDir.WithLock(true, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := record.checkTime(time.Now().UTC()); err != nil {
			return err
		}
		saved, err := readComposePlan(tx, digest)
		if err == nil {
			record = saved
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return write(tx, composePlanFilename(digest), record)
	})
	return record, err
}

func (a App) collectComposePlanEvidence(ctx context.Context, id, project, container, image string, transport ComposeDockerInspector, resolver registry.Resolver, expected *ComposePlanEvidence) (ComposePlanEvidence, error) {
	ref, err := registry.ParseReference(image)
	if err != nil || !registry.ValidDigest(ref.Selector) {
		return ComposePlanEvidence{}, ErrComposePinnedImage
	}
	observation, err := a.inspectComposeTarget(ctx, id, project, container, transport, expected)
	if err != nil {
		return ComposePlanEvidence{}, err
	}
	baseline := observation.container
	if !discovery.DockerReadyForUpdate(baseline.State, baseline.Health) || !planDigestPattern.MatchString(baseline.ID) ||
		!registry.ValidDigest(baseline.ImageID) || !composeServicePattern.MatchString(baseline.ComposeService) {
		return ComposePlanEvidence{}, ErrComposeBaseline
	}
	for _, member := range observation.snapshot.Containers {
		if member.ID != baseline.ID && member.ComposeProject == project && member.ComposeService == baseline.ComposeService {
			return ComposePlanEvidence{}, ErrComposeBaseline
		}
	}
	comparison, err := compareContainer(ctx, id, image, ref, observation.snapshot, baseline, observation.at, resolver)
	if err != nil {
		return ComposePlanEvidence{}, err
	}
	resolved := comparison.Registry
	if resolved.ReferenceDigest != ref.Selector || resolved.ManifestDigest != ref.Selector ||
		!registry.ValidDigest(resolved.ConfigDigest) || resolved.Platform.OS != "linux" || resolved.Platform.Architecture == "" {
		return ComposePlanEvidence{}, ErrComposePinnedImage
	}
	if !registry.ValidDigest(comparison.ObservedManifest) {
		return ComposePlanEvidence{}, ErrComposeBaseline
	}
	if comparison.ObservedManifest == resolved.ManifestDigest || comparison.ObservedConfigDigest == resolved.ConfigDigest {
		return ComposePlanEvidence{}, ErrComposeNoChange
	}
	host := observation.host
	repo := ref.Registry + "/" + ref.Repository
	evidence := ComposePlanEvidence{
		Target:  host.PlanTarget(),
		Project: observation.project, Service: baseline.ComposeService, ContainerID: baseline.ID,
		PreviousImage: repo + "@" + comparison.ObservedManifest, PreviousConfigDigest: comparison.ObservedConfigDigest,
		CandidateImage: repo + "@" + resolved.ManifestDigest, Candidate: resolved,
		AllowNoHealthcheck: discovery.DockerHealthcheckAbsent(baseline.Health),
	}
	if baseline.ImageID != comparison.ObservedConfigDigest {
		evidence.PreviousImageID = baseline.ImageID
	}
	if inspector, ok := transport.(ComposeModelInspector); ok && (expected == nil || expected.ModelSHA256 != "") {
		evidence.ModelSHA256, err = inspector.InspectComposeModel(ctx, host.Destination, host.Bastion, composeRequest(evidence))
		if err != nil {
			return ComposePlanEvidence{}, err
		}
		if !planDigestPattern.MatchString(evidence.ModelSHA256) {
			return ComposePlanEvidence{}, discovery.ErrComposeTransaction
		}
	}
	return evidence, nil
}

func (a App) ComposePlan(digest string) (ComposePlanRecord, error) {
	if !planDigestPattern.MatchString(digest) {
		return ComposePlanRecord{}, ErrPlanDigest
	}
	var record ComposePlanRecord
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		record, err = readComposePlan(tx, digest)
		return err
	})
	return record, err
}

func (a App) ApproveComposePlan(ctx context.Context, digest string, transport ComposeDockerInspector, resolver registry.Resolver) (ComposePlanRecord, error) {
	record, err := a.ComposePlan(digest)
	if err != nil {
		return ComposePlanRecord{}, err
	}
	if err := record.checkTime(time.Now().UTC()); err != nil {
		return ComposePlanRecord{}, err
	}
	old := record.Plan.Evidence
	current, err := a.collectComposePlanEvidence(ctx, old.Target.HostID, old.Project.Name, old.ContainerID, old.CandidateImage, transport, resolver, &old)
	if err != nil {
		return ComposePlanRecord{}, err
	}
	if !reflect.DeepEqual(current, old) {
		return ComposePlanRecord{}, ErrComposePlanDrift
	}
	err = a.StateDir.WithLock(false, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		saved, err := readComposePlan(tx, digest)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := saved.checkTime(now); err != nil {
			return err
		}
		if saved.Approval == nil {
			saved.Approval = &PlanApproval{PlanDigest: digest, OperatorUID: os.Geteuid(), ApprovedAt: now, ExpiresAt: saved.Plan.ExpiresAt}
			if err := write(tx, composePlanFilename(digest), saved); err != nil {
				return err
			}
		}
		record = saved
		return nil
	})
	return record, err
}

func readComposePlan(tx local.Tx, digest string) (ComposePlanRecord, error) {
	data, err := tx.Read(composePlanFilename(digest))
	if err != nil {
		return ComposePlanRecord{}, err
	}
	var record ComposePlanRecord
	if json.Unmarshal(data, &record) != nil {
		return ComposePlanRecord{}, ErrCorrupt
	}
	if record.Plan.SchemaVersion != planSchema {
		return ComposePlanRecord{}, ErrVersion
	}
	canonical, err := json.MarshalIndent(record, "", "  ")
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return ComposePlanRecord{}, ErrCorrupt
	}
	hash, err := digestPlan(record.Plan)
	plan := record.Plan
	if err != nil || hash != digest || record.Digest != digest ||
		plan.Action != composePlanAction || !validComposePlanEvidence(plan.Evidence) || plan.CreatedAt.IsZero() || !plan.ExpiresAt.Equal(plan.CreatedAt.Add(planLifetime)) {
		return ComposePlanRecord{}, ErrCorrupt
	}
	if approval := record.Approval; approval != nil &&
		(approval.PlanDigest != digest || approval.OperatorUID < 0 || approval.ApprovedAt.Before(plan.CreatedAt) ||
			!approval.ApprovedAt.Before(plan.ExpiresAt) || !approval.ExpiresAt.Equal(plan.ExpiresAt)) {
		return ComposePlanRecord{}, ErrCorrupt
	}
	return record, nil
}

func composePlanFilename(digest string) string { return "compose-plan-" + digest + ".json" }

func (record ComposePlanRecord) checkTime(now time.Time) error {
	if now.Before(record.Plan.CreatedAt) || !now.Before(record.Plan.ExpiresAt) ||
		(record.Approval != nil && now.Before(record.Approval.ApprovedAt)) {
		return ErrPlanExpired
	}
	return nil
}

func validComposePlanEvidence(evidence ComposePlanEvidence) bool {
	target := evidence.Target
	if (Host{ID: target.HostID, Destination: target.Destination, Bastion: target.Bastion}).validate() != nil ||
		evidence.Project.HostID != target.HostID || evidence.Project.HostRegistration != target.Registration || !validComposeProject(evidence.Project) ||
		!composeServicePattern.MatchString(evidence.Service) || !planDigestPattern.MatchString(evidence.ContainerID) ||
		!registry.ValidDigest(evidence.PreviousConfigDigest) || !registry.ValidDigest(evidence.Candidate.ConfigDigest) ||
		(evidence.PreviousImageID != "" && !registry.ValidDigest(evidence.PreviousImageID)) ||
		evidence.PreviousConfigDigest == evidence.Candidate.ConfigDigest || evidence.Candidate.Platform.OS != "linux" ||
		evidence.Candidate.Platform.Architecture == "" ||
		(evidence.ModelSHA256 != "" && !planDigestPattern.MatchString(evidence.ModelSHA256)) {
		return false
	}
	previous, err := registry.ParseReference(evidence.PreviousImage)
	if err != nil || !registry.ValidDigest(previous.Selector) {
		return false
	}
	candidate, err := registry.ParseReference(evidence.CandidateImage)
	return err == nil && candidate.Registry == previous.Registry && candidate.Repository == previous.Repository &&
		candidate.Selector == evidence.Candidate.ManifestDigest && candidate.Selector == evidence.Candidate.ReferenceDigest &&
		registry.ValidDigest(candidate.Selector) && candidate.Selector != previous.Selector
}

func (e ComposePlanEvidence) sourceImageID() string {
	if e.PreviousImageID != "" {
		return e.PreviousImageID
	}
	return e.PreviousConfigDigest
}

func composeRegistration(project ComposeProject) string {
	digest, _ := digestPlan(project)
	return digest
}

func composeRequest(evidence ComposePlanEvidence) discovery.ComposeTransaction {
	request := evidence.Project.ModelRequest(evidence.Service)
	request.ModelSHA256 = evidence.ModelSHA256
	request.AllowNoHealthcheck = evidence.AllowNoHealthcheck
	return request
}

// ModelRequest identifies the exact project files for a read-only model check.
func (p ComposeProject) ModelRequest(service string) discovery.ComposeTransaction {
	return discovery.ComposeTransaction{
		Files: p.ComposeFiles, Project: p.Name, Service: service, Registration: composeRegistration(p),
	}
}
