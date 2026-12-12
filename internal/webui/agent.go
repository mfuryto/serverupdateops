package webui

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type agentUpdateResult struct {
	Target     app.PlanTarget         `json:"target"`
	State      string                 `json:"state"`
	Build      string                 `json:"build,omitempty"`
	Detail     string                 `json:"detail,omitempty"`
	Receipt    any                    `json:"receipt,omitempty"`
	Image      string                 `json:"image,omitempty"`
	Workload   string                 `json:"workload,omitempty"`
	FinishedAt string                 `json:"finished_at,omitempty"`
	Inventory  *dockerUpdateInventory `json:"inventory,omitempty"`
}

func (d *dashboard) prepareAgent(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target                 app.PlanTarget           `json:"target"`
		Container              string                   `json:"container,omitempty"`
		Image                  string                   `json:"image,omitempty"`
		ApproveImage           bool                     `json:"approve_image,omitempty"`
		TokenOrigin            string                   `json:"token_origin,omitempty"`
		Selected               []agentwire.APTSelection `json:"selected,omitempty"`
		DependencyReviewAt     *time.Time               `json:"dependency_review_at,omitempty"`
		ApprovePhasingOverride bool                     `json:"approve_phasing_override,omitempty"`
		Confirm                string                   `json:"confirm,omitempty"`
		Finding                *app.APTFixRequest       `json:"finding,omitempty"`
		Reviewed               *app.APTFixCheck         `json:"reviewed,omitempty"`
		ApproveFix             bool                     `json:"approve_fix,omitempty"`
	}{operationPasswords: passwords}
	limit := int64(4096)
	if action == "agent-apt-upgrade-selected" {
		limit += agentwire.MaxAPTSelectionBytes
	}
	if !readOperationJSON(w, r, limit, &input) {
		return nil, false
	}
	if input.DependencyReviewAt != nil && ((action != "agent-apt-upgrade-selected" && action != "agent-apt-fix") ||
		len(input.Selected) != 0 || input.Finding != nil || input.Reviewed != nil || input.ApprovePhasingOverride) {
		http.Error(w, "Approve only the exact package group shown in the dependency review.", http.StatusBadRequest)
		return nil, false
	}
	if action == "agent-apt-upgrade-selected" && len(input.Selected) == 0 && input.DependencyReviewAt == nil {
		http.Error(w, "Select at least one package update.", http.StatusBadRequest)
		return nil, false
	}
	if input.ApprovePhasingOverride && action != "agent-apt-upgrade-selected" {
		http.Error(w, "Phasing override requires a selected package update.", http.StatusBadRequest)
		return nil, false
	}
	if action == "agent-apt-fix" && (!input.ApproveFix || (input.DependencyReviewAt == nil &&
		(input.Finding == nil || input.Reviewed == nil || input.Finding.Target != input.Target || input.Reviewed.Status != "candidate_fixes"))) {
		http.Error(w, "Review and approve the exact candidate for this advisory before updating.", http.StatusForbidden)
		return nil, false
	}
	reenroll := action == "agent-reenroll"
	if reenroll && (input.Target.Registration == "" || input.Target.HostID == "" || input.Confirm != input.Target.HostID) {
		http.Error(w, "Select a reused Host ID and confirm the exact ID to re-enroll its agent.", http.StatusBadRequest)
		return nil, false
	}
	install := action == "agent-install" || reenroll
	var resolver registry.Resolver
	if action == "agent-compose-readiness" && !rolloutwire.ValidDigest(input.Container) {
		http.Error(w, "Select an observed Compose container.", http.StatusBadRequest)
		return nil, false
	}
	if action == "agent-image-update" {
		ref, err := registry.ParseReference(input.Image)
		if !rolloutwire.ValidDigest(input.Container) || err != nil || !registry.ValidDigest(ref.Selector) {
			http.Error(w, "Review a verified candidate image digest before starting an update.", http.StatusBadRequest)
			return nil, false
		}
		if !input.ApproveImage {
			http.Error(w, "Approve the exact image digest before starting this update.", http.StatusForbidden)
			return nil, false
		}
		var ok bool
		resolver, ok = d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
	}
	ssh, ok := d.transport.(discovery.SSH)
	if !ok {
		http.Error(w, "The OpenSSH host agent transport is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	return func(ctx context.Context) (any, error) {
		aptAction := action == "agent-apt-refresh" || action == "agent-apt-upgrade" || action == "agent-apt-upgrade-selected" || action == "agent-apt-fix"
		if aptAction {
			reportAPTProgress(ctx, input.Target, "connecting")
		}
		host, err := d.reviewedMaintenanceHost(input.Target)
		if err != nil {
			return nil, err
		}
		if action == "agent-state" && !d.app.HasHostAgent(input.Target) {
			return agentUpdateResult{Target: input.Target, State: "not_installed"}, nil
		}
		key, err := app.EffectiveHostKey(ctx, host, ssh)
		if err != nil {
			return nil, err
		}
		enrolled, err := d.app.HostAgent(input.Target, key, install)
		if err != nil {
			return nil, err
		}
		client := discovery.AgentClient{SSH: ssh, Destination: host.Destination, Bastion: host.Bastion, HostKey: key, Key: enrolled.Key}
		if aptAction {
			client.APTProgress = func(stage agentwire.APTStage) {
				if stage == "" {
					reportAPTProgress(ctx, input.Target, "agent_running")
					return
				}
				reportAPTProgress(ctx, input.Target, string(stage))
			}
		}
		result := agentUpdateResult{Target: input.Target}
		switch action {
		case "agent-install", "agent-reenroll", "agent-state":
			var version string
			err := client.Call(ctx, "ping", nil, &version)
			if err == nil && version == agentwire.ProtocolV13 && !reenroll {
				matches, matchErr := ssh.HostAgentMatches(ctx, host.Destination, host.Bastion, key)
				switch {
				case matchErr != nil:
					result.Build = "unverified"
					result.Detail = updateError(matchErr)
				case matches:
					result.Build = "current"
				default:
					result.Build = "different"
				}
			} else if err == nil && supportedAgent(version) {
				result.Build = "older"
			}
			if install && (result.Build != "current" || reenroll) {
				bootstrap := ssh.InstallHostAgent
				if reenroll {
					bootstrap = ssh.ReenrollHostAgent
				}
				if err := bootstrap(ctx, host.Destination, host.Bastion, key, enrolled.Key); err != nil {
					return nil, err
				}
				err = client.Call(ctx, "ping", nil, &version)
				if err == nil && version == agentwire.ProtocolV13 {
					// Bootstrap verified the exact binary checksum before replacement.
					result.Build, result.Detail = "current", ""
				}
			}
			if err != nil {
				return nil, err
			}
			if !supportedAgent(version) || (install && version != agentwire.ProtocolV13) {
				return nil, discovery.ErrAgentUnavailable
			}
			if install && !enrolled.Installed {
				if err := d.app.MarkHostAgentInstalled(enrolled); err != nil {
					return nil, err
				}
			}
			result.State = "ready"
			if reenroll {
				result.Detail = "Agent re-enrolled and authenticated for this registration."
			}
			return result, nil
		case "agent-latest":
			return d.lastAgentUpdate(ctx, input.Target, client)
		case "agent-compose-readiness":
			observed, err := observedAgentContainer(ctx, client, input.Container)
			if err != nil {
				return nil, err
			}
			if err := d.checkAgentComposeFiles(ctx, client, host, observed); err != nil {
				return nil, err
			}
			result.State = "ready"
			return result, nil
		case "agent-apt-refresh", "agent-apt-upgrade":
			return d.runAgentAPT(ctx, input.Target, client, strings.TrimPrefix(action, "agent-"))
		case "agent-apt-fix":
			var protocol string
			if err := client.Call(ctx, "ping", nil, &protocol); err != nil {
				return nil, err
			}
			if protocol != agentwire.ProtocolV8 && protocol != agentwire.ProtocolV9 && protocol != agentwire.ProtocolV10 && protocol != agentwire.ProtocolV11 && protocol != agentwire.ProtocolV12 && protocol != agentwire.ProtocolV13 {
				return nil, errAgentFixProtocol
			}
			fix := &aptFixIntent{}
			var group agentwire.APTGroup
			if input.DependencyReviewAt == nil {
				fix.Finding, fix.Check = *input.Finding, *input.Reviewed
			} else {
				if protocol != agentwire.ProtocolV12 && protocol != agentwire.ProtocolV13 {
					return nil, errAgentDependencyProtocol
				}
				review, reviewedGroup, err := d.reviewedAPTGroup(input.Target, *input.DependencyReviewAt, true)
				if err != nil {
					return nil, err
				}
				fix, group = review.FixReview, reviewedGroup
			}
			pinned, err := ssh.PinHostKey(key)
			if err != nil {
				return nil, err
			}
			observer, ok := pinned.(app.APTFixTransport)
			if !ok {
				return nil, app.ErrFixUnavailable
			}
			check, err := d.app.CheckAPTFix(ctx, fix.Finding, true, observer)
			if err != nil {
				return nil, err
			}
			if check != fix.Check {
				return nil, app.ErrFixUnavailable
			}
			original := agentwire.APTSelection{Package: fix.Finding.Package, Architecture: fix.Finding.Architecture,
				Candidate: check.Candidate, ArchiveSHA256: check.Fix.Archive.SHA256}
			requested := []agentwire.APTSelection{original}
			if group.Reviewed {
				if !bindAPTAdvisorySelection(&group, original) {
					return nil, errAPTDependencyReview
				}
			} else {
				group.Selected = requested
			}
			command, data := aptGroupCommand(protocol, group)
			return d.recordAgentAPTWithVerification(ctx, input.Target, client, "apt-upgrade", command, data, requested, fix,
				func() aptAdvisoryVerification {
					reportAPTProgress(ctx, input.Target, "reassessing")
					verified, err := d.app.CheckAPTFix(ctx, fix.Finding, true, observer)
					result := aptAdvisoryVerification{Advisory: fix.Finding.Advisory, Status: "still_affected"}
					if err != nil {
						result.Status = "unverified"
					} else if verified.Status == "fixed_version_installed" {
						result.Status, result.Version = verified.Status, verified.Installed
					}
					return result
				})
		case "agent-apt-upgrade-selected":
			var protocol string
			if err := client.Call(ctx, "ping", nil, &protocol); err != nil {
				return nil, err
			}
			if !supportedAgent(protocol) || protocol == agentwire.ProtocolV1 {
				return nil, errAgentSelectionProtocol
			}
			group := agentwire.APTGroup{Selected: input.Selected, OverridePhasing: input.ApprovePhasingOverride}
			requested := input.Selected
			if input.DependencyReviewAt != nil {
				if protocol != agentwire.ProtocolV12 && protocol != agentwire.ProtocolV13 {
					return nil, errAgentDependencyProtocol
				}
				review, reviewedGroup, err := d.reviewedAPTGroup(input.Target, *input.DependencyReviewAt, false)
				if err != nil {
					return nil, err
				}
				group, requested = reviewedGroup, review.Requested
			}
			if limit := agentAPTSelectionLimit(protocol); limit != 0 && len(group.Selected) > limit {
				return nil, errAgentLargeSelectionProtocol
			}
			if group.OverridePhasing && protocol == agentwire.ProtocolV2 {
				return nil, errAgentOverrideProtocol
			}
			command, data := aptGroupCommand(protocol, group)
			return d.recordAgentAPTWithVerification(ctx, input.Target, client, "apt-upgrade", command, data, requested, nil, nil)
		case "agent-image-update":
			result, err := d.runAgentImageUpdate(ctx, host, input.Target, input.Container, input.Image, client, resolver)
			result.FinishedAt = time.Now().UTC().Format(time.RFC3339)
			if err == nil && (result.State == "verified" || result.State == "rolled_back") {
				if inventory, refreshErr := d.dockerUpdateInventory(ctx, input.Target, client); refreshErr == nil {
					inventory.Agent = true
					result.Inventory = &inventory
				}
			}
			return result, err
		default:
			return nil, errors.New("unknown agent action")
		}
	}, true
}

func supportedAgent(protocol string) bool {
	switch protocol {
	case agentwire.ProtocolV1, agentwire.ProtocolV2, agentwire.ProtocolV3, agentwire.ProtocolV4,
		agentwire.ProtocolV5, agentwire.ProtocolV6, agentwire.ProtocolV7, agentwire.ProtocolV8, agentwire.ProtocolV9, agentwire.ProtocolV10, agentwire.ProtocolV11, agentwire.ProtocolV12, agentwire.ProtocolV13:
		return true
	default:
		return false
	}
}

func aptGroupCommand(protocol string, group agentwire.APTGroup) (string, any) {
	if protocol == agentwire.ProtocolV12 || protocol == agentwire.ProtocolV13 {
		return agentwire.APTUpgradeGroup, group
	}
	if group.OverridePhasing {
		return agentwire.APTUpgradeOverridePhasing, group.Selected
	}
	return agentwire.APTUpgradeSelected, group.Selected
}

func bindAPTAdvisorySelection(group *agentwire.APTGroup, original agentwire.APTSelection) bool {
	if group.OverridePhasing {
		return false
	}
	for i, pkg := range group.Selected {
		if pkg.Package == original.Package && pkg.Architecture == original.Architecture && pkg.Candidate == original.Candidate {
			group.Selected[i] = original
			return true
		}
	}
	return false
}

var errAgentDependencyProtocol = errors.New("Choose Update agent before installing a reviewed package group with dependencies.")

var errAgentSelectionProtocol = errors.New("Choose Update agent before upgrading selected packages on this server.")
var errAgentLargeSelectionProtocol = errors.New("Choose Update agent before installing a package selection of this size.")

func agentAPTSelectionLimit(protocol string) int {
	switch protocol {
	case agentwire.ProtocolV11, agentwire.ProtocolV12, agentwire.ProtocolV13:
		return 0
	case agentwire.ProtocolV10:
		return agentwire.V10MaxAPTSelections
	default:
		return agentwire.LegacyMaxAPTSelections
	}
}

var errAgentOverrideProtocol = errors.New("Choose Update agent before overriding phased updates on this server.")
var errAgentFixProtocol = errors.New("Choose Update agent before applying an advisory fix from this screen.")

func (d *dashboard) lastAgentUpdate(ctx context.Context, target app.PlanTarget, client discovery.AgentClient) (agentUpdateResult, error) {
	result := agentUpdateResult{Target: target, State: "complete"}
	var receipt struct {
		Result agentwire.Response `json:"result"`
		ID     string             `json:"id"`
	}
	if err := client.Call(ctx, "latest", nil, &receipt); err != nil {
		return result, err
	}
	if receipt.ID == "" {
		result.Detail = "No agent updates have been recorded on this server."
		return result, nil
	}
	result.Receipt = receipt
	if receipt.Result.State == "running" {
		return result, nil
	}
	// A browser or SSH connection can disappear after the agent has started.
	// Restore the controller's record with the existing read-only checks.
	docker, err := d.app.DockerUpdates()
	if err != nil {
		return result, err
	}
	for _, previous := range docker {
		if previous.Plan.Target == target && (previous.State == "dispatching" || previous.State == "unknown") {
			current, err := d.app.ManageDockerUpdate(ctx, previous.Digest, "reconcile", client)
			result.State, result.Receipt = current.State, current
			return result, err
		}
	}
	compose, err := d.app.ComposeRollouts()
	if err != nil {
		return result, err
	}
	for _, previous := range compose {
		if previous.Target == target && (previous.State == "dispatching" || previous.State == "unknown") {
			current, err := d.app.ReconcileComposeRollout(ctx, previous.PlanDigest, client)
			result.State, result.Receipt = current.State, current
			return result, err
		}
	}
	return result, nil
}

func (d *dashboard) hostAgentClient(ctx context.Context, host app.Host) (discovery.AgentClient, error) {
	ssh, ok := d.transport.(discovery.SSH)
	if !ok {
		return discovery.AgentClient{}, discovery.ErrAgentUnavailable
	}
	target := host.PlanTarget()
	key, err := app.EffectiveHostKey(ctx, host, ssh)
	if err != nil {
		return discovery.AgentClient{}, err
	}
	enrolled, err := d.app.HostAgent(target, key, false)
	if err != nil {
		return discovery.AgentClient{}, err
	}
	if !enrolled.Installed {
		return discovery.AgentClient{}, app.ErrAgentNotEnrolled
	}
	return discovery.AgentClient{SSH: ssh, Destination: host.Destination, Bastion: host.Bastion, HostKey: key, Key: enrolled.Key}, nil
}

var errAgentCandidateDrift = errors.New("The candidate image changed since review. Check for updates and review the new digest.")
var errAgentComposeMoved = errors.New("The Compose project location changed. Choose Review project location on the Compose stack before updating")
var errAgentComposePaths = errors.New("Compose project files could not be identified. Update the host agent and check the service again.")
var errAgentContainerProtocol = errors.New("Choose Update agent before updating containers without a Docker health check.")
var errAgentImageUnverified = errors.New("The current and candidate image could not both be verified")

func (d *dashboard) runAgentImageUpdate(ctx context.Context, host app.Host, target app.PlanTarget, container, reviewedImage string,
	client discovery.AgentClient, resolver registry.Resolver) (agentUpdateResult, error) {
	result := agentUpdateResult{Target: target, Image: reviewedImage}
	observed, err := observedAgentContainer(ctx, client, container)
	if err != nil {
		return result, err
	}
	result.Workload = observed.Name
	if discovery.DockerHealthcheckAbsent(observed.Health) {
		var protocol string
		if err := client.Call(ctx, "ping", nil, &protocol); err != nil {
			return result, err
		}
		if protocol != agentwire.ProtocolV13 {
			return result, errAgentContainerProtocol
		}
	}
	if observed.ComposeProject != "" {
		result.Workload = observed.ComposeProject + " / " + observed.ComposeService
	}
	check, err := app.CheckDockerUpdate(ctx, host, container, client, resolver)
	if err != nil {
		return result, err
	}
	image, tracking, err := agentCandidateImage(check)
	if err != nil {
		return result, err
	}
	if image == "" {
		result.State = "current"
		return result, nil
	}
	if image != reviewedImage {
		return result, errAgentCandidateDrift
	}
	if observed.ComposeProject == "" {
		draft, err := d.app.CreateDockerUpdate(ctx, target, container, image, tracking, client.HostKey, client, resolver)
		if err != nil {
			return result, err
		}
		if _, err := d.app.ManageDockerUpdate(ctx, draft.Digest, "approve", client); err != nil {
			return result, err
		}
		updated, err := d.app.ManageDockerUpdate(ctx, draft.Digest, "start", client)
		result.State, result.Receipt = updated.State, updated
		return result, err
	}
	if err := d.ensureAgentComposeProject(ctx, host, observed, client); err != nil {
		return result, err
	}
	draft, err := d.app.CreateComposePlan(ctx, host.ID, observed.ComposeProject, container, image, client, resolver)
	if err != nil {
		return result, err
	}
	if draft.Plan.Evidence.Target != target {
		return result, app.ErrHostEdited
	}
	if _, err := d.app.ApproveComposePlan(ctx, draft.Digest, client, resolver); err != nil {
		return result, err
	}
	updated, err := d.rolloutAgentComposePlan(ctx, draft.Digest, client, resolver)
	result.State, result.Receipt = updated.State, updated
	return result, err
}

func agentCandidateImage(check app.DockerUpdateCheck) (string, string, error) {
	if check.Tags != nil {
		return check.Tags.PinnedImage, check.Tags.CandidateTag, nil
	}
	compared := check.Comparison
	if compared != nil && compared.ConfigComparison == "match" {
		return "", "", nil
	}
	if compared == nil || compared.ConfigComparison != "different" || compared.ManifestComparison != "different" {
		return "", "", errAgentImageUnverified
	}
	tracking := compared.RegistryReference
	ref, err := registry.ParseReference(tracking)
	if err != nil {
		return "", "", err
	}
	ref.Selector = compared.Registry.ManifestDigest
	return ref.String(), tracking, nil
}

func (d *dashboard) rolloutAgentComposePlan(ctx context.Context, digest string, client app.ComposeExecutionTransport, resolver registry.Resolver) (app.ComposeRollout, error) {
	updated, err := d.app.StartComposeRollout(ctx, digest, client, resolver)
	if errors.Is(err, app.ErrComposeRolloutHealth) && updated.State == "unhealthy" {
		rolled, rollbackErr := d.app.RollbackComposeRollout(ctx, digest, client)
		if rolled.PlanDigest != "" {
			return rolled, rollbackErr
		}
		return updated, rollbackErr
	}
	return updated, err
}

func observedAgentContainer(ctx context.Context, client discovery.AgentClient, id string) (discovery.DockerContainer, error) {
	snapshot, err := client.InspectDocker(ctx, client.Destination, client.Bastion)
	if err != nil {
		return discovery.DockerContainer{}, err
	}
	for _, entry := range snapshot.Containers {
		if entry.ID == id {
			return entry, nil
		}
	}
	return discovery.DockerContainer{}, app.ErrDockerContainer
}

func (d *dashboard) checkAgentComposeFiles(ctx context.Context, client discovery.AgentClient, host app.Host, observed discovery.DockerContainer) error {
	if observed.ComposeProject == "" {
		return app.ErrDockerContainer
	}
	projects, err := d.app.ComposeProjects()
	if err != nil {
		return err
	}
	directory, names := observed.ComposeDirectory, strings.Split(observed.ComposeFiles, ",")
	for _, project := range projects.Projects {
		if project.HostID == host.ID && project.HostRegistration == host.Registration && project.Name == observed.ComposeProject {
			if composeLocationChanged(project, observed) {
				return errAgentComposeMoved
			}
			directory = project.Directory
			names = make([]string, 0, len(project.Files))
			for _, file := range project.Files {
				names = append(names, file.Path)
			}
			break
		}
	}
	if directory == "" {
		return errAgentComposePaths
	}
	_, err = client.InspectComposeFiles(ctx, host.Destination, host.Bastion, directory, names)
	return err
}

func (d *dashboard) ensureAgentComposeProject(ctx context.Context, host app.Host, observed discovery.DockerContainer, client app.ComposeInspector) error {
	projects, err := d.app.ComposeProjects()
	if err != nil {
		return err
	}
	for _, project := range projects.Projects {
		if project.HostID == host.ID && project.HostRegistration == host.Registration && project.Name == observed.ComposeProject {
			if composeLocationChanged(project, observed) {
				return errAgentComposeMoved
			}
			return nil
		}
	}
	if observed.ComposeDirectory == "" {
		return errAgentComposePaths
	}
	_, err = d.app.RegisterCompose(ctx, host.ID, observed.ComposeProject, observed.ComposeDirectory, strings.Split(observed.ComposeFiles, ","), false, client)
	return err
}
