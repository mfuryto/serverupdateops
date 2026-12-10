package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"regexp"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const (
	planSchema   = 1
	planLifetime = 30 * time.Minute
)

var (
	ErrPlanDigest     = errors.New("plan reference must be a complete lowercase SHA-256 digest")
	ErrPlanExpired    = errors.New("plan is expired or the controller clock has moved backwards")
	ErrPlanDrift      = errors.New("target or APT evidence changed since planning; create a new plan")
	ErrPlanPackage    = errors.New("planning requires a healthy installed, unheld package with a newer cached APT candidate")
	ErrPlanExecution  = errors.New("execution requires a valid Ed25519 host key, artifact SHA-256 and systemd service")
	ErrPlanSource     = errors.New("candidate has no fresh source trusted by APT in the requested scope")
	ErrPlanNotReady   = errors.New("dpkg audit or an observed package-manager lock blocks planning")
	planDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type APTPlanner interface {
	APTAssessor
	SimulateAPTUpgrade(context.Context, string, string, discovery.APTRemoteUpgrade) error
}

type UpdatePlan struct {
	SchemaVersion int            `json:"schema_version"`
	Action        string         `json:"action"`
	Target        PlanTarget     `json:"target"`
	Package       PlanPackage    `json:"package"`
	SecurityOnly  bool           `json:"security_only"`
	CreatedAt     time.Time      `json:"created_at"`
	ExpiresAt     time.Time      `json:"expires_at"`
	Execution     *ExecutionSpec `json:"execution,omitempty"`
	Fix           *APTFix        `json:"fix,omitempty"`
}

type ExecutionSpec struct {
	HostKey  string `json:"host_key"`
	Artifact string `json:"artifact_sha256"`
	Service  string `json:"service"`
}

type HostKeyPinner interface {
	PinHostKey(string) (discovery.PinnedAPT, error)
}

func pinPlanTransport(spec *ExecutionSpec, transport APTPlanner) (APTPlanner, error) {
	if spec == nil {
		return transport, nil
	}
	pinner, ok := transport.(HostKeyPinner)
	if !ok {
		return nil, errors.New("transport cannot pin the approved SSH host key")
	}
	return pinner.PinHostKey(spec.HostKey)
}

type PlanTarget struct {
	HostID       string `json:"host_id"`
	Destination  string `json:"destination"`
	Bastion      string `json:"bastion,omitempty"`
	Registration string `json:"registration,omitempty"`
}

func (h Host) PlanTarget() PlanTarget {
	return PlanTarget{HostID: h.ID, Destination: h.Destination, Bastion: h.Bastion, Registration: h.Registration}
}

// StorageKey keeps host-scoped records separate when a retired ID is reused.
func (p PlanTarget) StorageKey() string {
	if p.Registration == "" {
		return p.HostID
	}
	return "registration-" + p.Registration
}

type PlanPackage struct {
	Selector          string                `json:"selector"`
	Architecture      string                `json:"architecture"`
	Installed         string                `json:"installed"`
	Candidate         string                `json:"candidate"`
	CandidatePriority int                   `json:"candidate_priority"`
	Sources           []discovery.APTSource `json:"sources"`
}

type PlanApproval struct {
	PlanDigest  string    `json:"plan_digest"`
	OperatorUID int       `json:"operator_uid"`
	ApprovedAt  time.Time `json:"approved_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type PlanRecord struct {
	Digest   string        `json:"digest"`
	Plan     UpdatePlan    `json:"plan"`
	Approval *PlanApproval `json:"approval,omitempty"`
}

func (a App) CreatePlan(ctx context.Context, id, selector string, securityOnly bool, transport APTPlanner) (PlanRecord, error) {
	return a.CreatePlanWithExecution(ctx, id, selector, securityOnly, nil, transport)
}

func (a App) CreatePlanWithExecution(ctx context.Context, id, selector string, securityOnly bool, execution *ExecutionSpec, transport APTPlanner) (PlanRecord, error) {
	if execution != nil && (!rolloutwire.ValidDigest(execution.Artifact) ||
		!rolloutwire.ValidService(execution.Service) || rolloutwire.ValidateHostKey(execution.HostKey) != nil) {
		return PlanRecord{}, ErrPlanExecution
	}
	transport, err := pinPlanTransport(execution, transport)
	if err != nil {
		return PlanRecord{}, err
	}
	if err := discovery.ValidatePackage(selector); err != nil {
		return PlanRecord{}, err
	}
	host, err := a.Host(id)
	if err != nil {
		return PlanRecord{}, err
	}
	target := host.PlanTarget()
	pkg, err := inspectUpgrade(ctx, target, selector, securityOnly, transport)
	if err != nil {
		return PlanRecord{}, err
	}
	return a.saveAPTPlan(ctx, target, pkg, securityOnly, execution, nil)
}

func (a App) saveAPTPlan(ctx context.Context, target PlanTarget, pkg PlanPackage, securityOnly bool, execution *ExecutionSpec, fix *APTFix) (PlanRecord, error) {
	now := time.Now().UTC()
	plan := UpdatePlan{
		SchemaVersion: planSchema, Action: "apt_upgrade", Target: target, Package: pkg, SecurityOnly: securityOnly,
		CreatedAt: now, ExpiresAt: now.Add(planLifetime), Execution: execution, Fix: fix,
	}
	if execution != nil && !executionRequest(PlanRecord{Plan: plan}, "apply").Change.Valid() {
		return PlanRecord{}, ErrPlanPackage
	}
	digest, err := digestPlan(plan)
	if err != nil {
		return PlanRecord{}, err
	}
	record := PlanRecord{Digest: digest, Plan: plan}
	err = a.StateDir.WithLock(true, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		previous, err := readPlan(tx, digest)
		if err == nil {
			record = previous
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return write(tx, planFilename(digest), record)
	})
	return record, err
}

func (a App) Plan(digest string) (PlanRecord, error) {
	if !planDigestPattern.MatchString(digest) {
		return PlanRecord{}, ErrPlanDigest
	}
	var record PlanRecord
	err := a.StateDir.WithLock(false, func(tx local.Tx) error {
		var err error
		record, err = readPlan(tx, digest)
		return err
	})
	return record, err
}

func (a App) ApprovePlan(ctx context.Context, digest string, transport APTPlanner) (PlanRecord, error) {
	record, err := a.Plan(digest)
	if err != nil {
		return PlanRecord{}, err
	}
	if err := record.checkTime(time.Now().UTC()); err != nil {
		return PlanRecord{}, err
	}
	plan := record.Plan
	host, err := a.Host(plan.Target.HostID)
	if err != nil {
		return PlanRecord{}, err
	}
	if host.PlanTarget() != plan.Target {
		return PlanRecord{}, ErrPlanDrift
	}
	if record.Approval != nil {
		return record, nil
	}
	transport, err = pinPlanTransport(plan.Execution, transport)
	if err != nil {
		return PlanRecord{}, err
	}
	current, err := inspectUpgrade(ctx, plan.Target, plan.Package.Selector, plan.SecurityOnly, transport)
	if err != nil {
		return PlanRecord{}, err
	}
	if !reflect.DeepEqual(current, plan.Package) {
		return PlanRecord{}, ErrPlanDrift
	}
	if err := verifyPlanFix(ctx, plan, transport); err != nil {
		return PlanRecord{}, err
	}

	err = a.StateDir.WithLock(false, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := readPlan(tx, digest)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if err := current.checkTime(now); err != nil {
			return err
		}
		if current.Approval == nil {
			current.Approval = &PlanApproval{
				PlanDigest: digest, OperatorUID: os.Geteuid(), ApprovedAt: now, ExpiresAt: current.Plan.ExpiresAt,
			}
			if err := write(tx, planFilename(digest), current); err != nil {
				return err
			}
		}
		record = current
		return nil
	})
	return record, err
}

func inspectUpgrade(ctx context.Context, target PlanTarget, selector string, securityOnly bool, transport APTPlanner) (PlanPackage, error) {
	evidence, err := transport.AssessAPT(ctx, target.Destination, target.Bastion, selector)
	if err != nil {
		return PlanPackage{}, err
	}
	return planUpgrade(ctx, target, evidence, securityOnly, transport)
}

func eligibleAPTSource(sources []discovery.APTSource, securityOnly bool) bool {
	for _, source := range sources {
		if source.APTTrusted != nil && *source.APTTrusted && source.MetadataStatus == "fresh" &&
			(!securityOnly || source.SecurityPocket == "vendor_security") {
			return true
		}
	}
	return false
}

func planUpgrade(ctx context.Context, target PlanTarget, evidence discovery.APTAssessment, securityOnly bool, transport APTPlanner) (PlanPackage, error) {
	dpkg := evidence.DPKG
	if dpkg == nil || len(dpkg.Status) != 3 || dpkg.Status[1:] != "i " || dpkg.Held || evidence.Installed == "" ||
		evidence.Candidate == "" || evidence.Relation != "newer" || !evidence.CandidateInCachedIndex ||
		evidence.CandidatePriority == nil {
		return PlanPackage{}, ErrPlanPackage
	}
	readiness := evidence.Readiness
	if readiness.DPKGAudit != "no_issues_reported" || readiness.FrontendLock == "held" ||
		readiness.DPKGLock == "held" || readiness.ListsLock == "held" {
		return PlanPackage{}, ErrPlanNotReady
	}
	pkg := PlanPackage{
		Selector: evidence.Package + ":" + evidence.LookupArchitecture, Architecture: dpkg.Architecture,
		Installed: evidence.Installed, Candidate: evidence.Candidate, CandidatePriority: *evidence.CandidatePriority,
	}
	for _, source := range evidence.CandidateSources {
		// Age advances continuously. The dated release evidence remains bound.
		source.AgeSeconds = nil
		pkg.Sources = append(pkg.Sources, source)
	}
	if !eligibleAPTSource(evidence.CandidateSources, securityOnly) {
		return PlanPackage{}, ErrPlanSource
	}
	if err := transport.SimulateAPTUpgrade(ctx, target.Destination, target.Bastion, discovery.APTRemoteUpgrade{
		Selector: pkg.Selector, Architecture: pkg.Architecture, Installed: pkg.Installed, Candidate: pkg.Candidate,
	}); err != nil {
		return PlanPackage{}, err
	}
	return pkg, nil
}

func planFilename(digest string) string {
	return "plan-" + digest + ".json"
}

func digestPlan(plan any) (string, error) {
	data, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func readPlan(tx local.Tx, digest string) (PlanRecord, error) {
	data, err := tx.Read(planFilename(digest))
	if err != nil {
		return PlanRecord{}, err
	}
	var record PlanRecord
	if json.Unmarshal(data, &record) != nil {
		return PlanRecord{}, ErrCorrupt
	}
	if record.Plan.SchemaVersion != planSchema {
		return PlanRecord{}, ErrVersion
	}
	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil || !bytes.Equal(data, append(encoded, '\n')) {
		return PlanRecord{}, ErrCorrupt
	}
	recomputed, err := digestPlan(record.Plan)
	if err != nil || record.Digest != digest || recomputed != digest ||
		record.Plan.Action != "apt_upgrade" || !record.Plan.ExpiresAt.Equal(record.Plan.CreatedAt.Add(planLifetime)) {
		return PlanRecord{}, ErrCorrupt
	}
	if approval := record.Approval; approval != nil &&
		(approval.PlanDigest != digest || approval.OperatorUID < 0 || approval.ApprovedAt.Before(record.Plan.CreatedAt) ||
			!approval.ApprovedAt.Before(record.Plan.ExpiresAt) || !approval.ExpiresAt.Equal(record.Plan.ExpiresAt)) {
		return PlanRecord{}, ErrCorrupt
	}
	return record, nil
}

func (r PlanRecord) checkTime(now time.Time) error {
	if now.Before(r.Plan.CreatedAt) || !now.Before(r.Plan.ExpiresAt) ||
		(r.Approval != nil && now.Before(r.Approval.ApprovedAt)) {
		return ErrPlanExpired
	}
	return nil
}
