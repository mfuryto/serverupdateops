package app

import (
	"context"
	"errors"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type AssistedAPTPlan struct {
	PlanRecord
	Note string `json:"planning_note,omitempty"`
}

type aptPolicyObserver interface {
	candidateObserver
	ReadAPTPolicy(context.Context, string, string) (rolloutwire.Policy, error)
}

func (a App) CreateAssistedAPTPlan(ctx context.Context, target PlanTarget, selector string, securityOnly bool, transport APTPlanner) (AssistedAPTPlan, error) {
	if err := discovery.ValidatePackage(selector); err != nil {
		return AssistedAPTPlan{}, err
	}
	host, err := a.reviewedAPTHost(target)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	planner, key, err := assistedAPTTransport(ctx, host, transport)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	pkg, err := inspectUpgrade(ctx, target, selector, securityOnly, planner)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	return a.saveAssistedAPTPlan(ctx, host, target, pkg, securityOnly, nil, planner, key)
}

func (a App) CreateAssistedAPTFixPlan(ctx context.Context, request APTFixRequest, reviewed APTFixCheck, securityOnly bool, transport APTFixTransport) (AssistedAPTPlan, error) {
	host, err := a.reviewedAPTHost(request.Target)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	planner, key, err := assistedAPTTransport(ctx, host, transport)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	fixer, ok := planner.(APTFixTransport)
	if !ok {
		return AssistedAPTPlan{}, ErrFixUnavailable
	}
	check, evidence, err := a.assessAPTFix(ctx, request, securityOnly, fixer)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	if check.Status != "candidate_fixes" || check != reviewed {
		return AssistedAPTPlan{}, ErrFixUnavailable
	}
	pkg, err := planUpgrade(ctx, request.Target, evidence, securityOnly, fixer)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	return a.saveAssistedAPTPlan(ctx, host, request.Target, pkg, securityOnly, &check.Fix, planner, key)
}

func (a App) reviewedAPTHost(target PlanTarget) (Host, error) {
	host, err := a.Host(target.HostID)
	if err != nil {
		return Host{}, err
	}
	if host.Destination != target.Destination || host.Bastion != target.Bastion {
		return Host{}, ErrHostEdited
	}
	return host, nil
}

func assistedAPTTransport(ctx context.Context, host Host, transport APTPlanner) (APTPlanner, string, error) {
	key, err := EffectiveHostKey(ctx, host, transport)
	if errors.Is(err, discovery.ErrKnownHostKey) || errors.Is(err, discovery.ErrKeyUnverified) {
		return transport, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	pinned, err := pinPlanTransport(&ExecutionSpec{HostKey: key}, transport)
	return pinned, key, err
}

func (a App) saveAssistedAPTPlan(ctx context.Context, host Host, target PlanTarget, pkg PlanPackage, securityOnly bool, fix *APTFix, planner APTPlanner, key string) (AssistedAPTPlan, error) {
	execution, note, err := policyAPTExecution(ctx, target, pkg, fix, planner, key)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	current, err := a.reviewedAPTHost(target)
	if err != nil {
		return AssistedAPTPlan{}, err
	}
	if current.HostKey != host.HostKey {
		return AssistedAPTPlan{}, ErrHostEdited
	}
	record, err := a.saveAPTPlan(ctx, target, pkg, securityOnly, execution, fix)
	return AssistedAPTPlan{PlanRecord: record, Note: note}, err
}

func policyAPTExecution(ctx context.Context, target PlanTarget, pkg PlanPackage, fix *APTFix, planner APTPlanner, key string) (*ExecutionSpec, string, error) {
	if key == "" {
		return nil, "Enroll an independently verified Ed25519 host key in OpenSSH or Inventory to use the server's rollout policy.", nil
	}
	observer, ok := planner.(aptPolicyObserver)
	if !ok {
		return nil, "Reading the APT rollout policy is unavailable.", nil
	}
	policy, err := observer.ReadAPTPolicy(ctx, target.Destination, target.Bastion)
	if err != nil {
		return nil, "", err
	}
	if policy.Version == 0 {
		return nil, "The APT helper or a readable, protected rollout policy is missing on the server.", nil
	}
	name, _, _ := strings.Cut(pkg.Selector, ":")
	var archive discovery.APTCandidate
	if fix != nil {
		archive = fix.Archive
	} else {
		archive, err = observer.APTCandidate(ctx, target.Destination, target.Bastion, pkg.Selector, pkg.Candidate, pkg.Architecture)
		if errors.Is(err, discovery.ErrAPTCandidate) {
			return nil, "The exact package archive checksum could not be verified from the cached indexes.", nil
		}
		if err != nil {
			return nil, "", err
		}
	}
	var execution *ExecutionSpec
	for _, entry := range policy.Allowed {
		if entry.Package != name || entry.Architecture != pkg.Architecture || entry.Installed != pkg.Installed ||
			entry.Candidate != pkg.Candidate || entry.Artifact != archive.SHA256 {
			continue
		}
		if execution != nil && execution.Service != entry.Service {
			return nil, "The server's rollout policy specifies more than one service for this upgrade.", nil
		}
		execution = &ExecutionSpec{HostKey: key, Artifact: archive.SHA256, Service: entry.Service}
	}
	if execution == nil {
		return nil, "The server's rollout policy has no entry matching the package, versions and verified archive.", nil
	}
	return execution, "", nil
}
