package webui

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type updateTransport interface {
	app.APTPlanner
	app.HostKeyPinner
	app.ComposeExecutionTransport
	app.ComposeInspector
}

type operation struct {
	ID        uint64                `json:"id"`
	Action    string                `json:"action"`
	Running   bool                  `json:"running"`
	Started   time.Time             `json:"started_at"`
	Result    any                   `json:"result,omitempty"`
	Error     string                `json:"error,omitempty"`
	ErrorCode string                `json:"error_code,omitempty"`
	APT       *aptOperationProgress `json:"apt_progress,omitempty"`
	Compose   *composeStackResult   `json:"compose_progress,omitempty"`
	Image     *imageProgress        `json:"image_progress,omitempty"`
}

type aptOperationProgress struct {
	Target  app.PlanTarget `json:"target"`
	Started time.Time      `json:"started_at"`
	Stage   string         `json:"stage"`
}

type aptProgressKey struct{}
type composeProgressKey struct{}
type imageProgressKey struct{}

type imageProgress struct {
	Target   app.PlanTarget `json:"target"`
	Started  time.Time      `json:"started_at"`
	Stage    string         `json:"stage"`
	Workload string         `json:"workload,omitempty"`
}

func reportImageProgress(ctx context.Context, target app.PlanTarget, stage, workload string) {
	if report, ok := ctx.Value(imageProgressKey{}).(func(app.PlanTarget, string, string)); ok {
		report(target, stage, workload)
	}
}

func reportAPTProgress(ctx context.Context, target app.PlanTarget, stage string) {
	if report, ok := ctx.Value(aptProgressKey{}).(func(app.PlanTarget, string)); ok {
		report(target, stage)
	}
}

type operations struct {
	mu           sync.Mutex
	last         operation
	done         chan struct{}
	dockerAccess *dockerAccessReview
}

func (o *operations) current() operation {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last
}

func (o *operations) wait() {
	o.mu.Lock()
	done := o.done
	o.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

type updateAction func(context.Context) (any, error)

func (d *dashboard) submit(w http.ResponseWriter, action string, run updateAction, passwords []discovery.Password) {
	submitted := false
	defer func() {
		if !submitted {
			clearPasswords(passwords)
		}
	}()
	if d.ctx.Err() != nil {
		http.Error(w, "The dashboard is shutting down.", http.StatusServiceUnavailable)
		return
	}
	select {
	case d.running <- struct{}{}:
	default:
		http.Error(w, "An operation is already running.", http.StatusTooManyRequests)
		return
	}
	if d.clientUpdate != nil && d.clientUpdate.Status().State == "installing" {
		<-d.running
		http.Error(w, "Wait for the client update to finish before starting maintenance.", http.StatusConflict)
		return
	}
	d.operations.mu.Lock()
	job := operation{ID: d.operations.last.ID + 1, Action: action, Running: true, Started: time.Now().UTC()}
	done := make(chan struct{})
	d.operations.last, d.operations.done = job, done
	d.operations.mu.Unlock()
	submitted = true
	go func(job operation) {
		defer close(done)
		// The explicit dispatch survives browser reloads. Shutdown cancels
		// the transport; the application owns durable reconciliation.
		ctx, cancel := context.WithTimeout(d.ctx, 40*time.Minute)
		defer cancel()
		started := job.Started
		ctx = context.WithValue(ctx, aptProgressKey{}, func(target app.PlanTarget, stage string) {
			d.operations.mu.Lock()
			defer d.operations.mu.Unlock()
			d.operations.last.APT = &aptOperationProgress{Target: target, Started: started, Stage: stage}
		})
		ctx = context.WithValue(ctx, composeProgressKey{}, func(progress composeStackResult) {
			d.operations.mu.Lock()
			defer d.operations.mu.Unlock()
			d.operations.last.Compose = &progress
		})
		ctx = context.WithValue(ctx, imageProgressKey{}, func(target app.PlanTarget, stage, workload string) {
			d.operations.mu.Lock()
			defer d.operations.mu.Unlock()
			d.operations.last.Image = &imageProgress{Target: target, Started: started, Stage: stage, Workload: workload}
		})
		var result any
		err := ctx.Err()
		if err == nil {
			result, err = run(discovery.WithPasswords(ctx, passwords))
		}
		job.Running, job.Result = false, result
		if err != nil {
			job.Error = updateError(err)
			if errors.Is(err, discovery.ErrDockerSocket) {
				job.ErrorCode = "docker_socket_denied"
			} else if errors.Is(err, registry.ErrTokenOrigin) {
				job.ErrorCode = "registry_token_origin"
			} else if field := rejectedPassword(err); field != "" {
				job.ErrorCode = field + "_auth_failed"
			}
		}
		clearPasswords(passwords)
		d.operations.mu.Lock()
		// A reader that observes the final result can submit the next job.
		// Keep publication ordered with any new submission waiting on mu.
		<-d.running
		d.operations.last = job
		d.operations.mu.Unlock()
	}(job)
	writeJSONStatus(w, http.StatusAccepted, job)
}

func (d *dashboard) maintenance(w http.ResponseWriter, r *http.Request, action string, sameOrigin bool) {
	switch action {
	case "operation", "history", "projects", "docker-history", "agents", "activity":
		if acceptMethod(w, r, http.MethodGet) && d.authorize(w, r) {
			d.maintenanceStatus(w, action)
		}
		return
	case "vendor-detect", "vendor-refresh", "apt-helper-install", "apt-helper-setup", "apt-list-updates", "apt-fix-check", "apt-fix-plan", "docker-inventory", "docker-check-all", "docker-check-update", "docker-compare", "docker-find-tags", "docker-plan", "docker-approve",
		"docker-access-review", "docker-access-grant", "agent-state", "agent-install", "agent-reenroll", "agent-latest", "agent-apt-refresh", "agent-apt-upgrade", "agent-apt-upgrade-selected", "agent-apt-fix", "agent-apt-report", "agent-image-readiness", "agent-compose-stack-update", "agent-image-update",
		"docker-start", "docker-reconcile", "docker-show", "apt-plan", "apt-show", "apt-approve", "apt-preview", "apt-start",
		"apt-status", "apt-reconcile", "apt-continue", "compose-register", "compose-plan", "compose-show",
		"compose-approve", "compose-start", "compose-status", "compose-reconcile", "compose-rollback":
	default:
		http.NotFound(w, r)
		return
	}
	if !acceptMethod(w, r, http.MethodPost) {
		return
	}
	if !sameOrigin {
		http.Error(w, "A same-origin request is required.", http.StatusForbidden)
		return
	}
	if !d.authorize(w, r) {
		return
	}
	if action == "agent-apt-report" {
		d.aptAgentReport(w, r)
		return
	}
	if action == "vendor-detect" {
		d.detectVendor(w, r)
		return
	}
	var input operationPasswords
	defer func() { clear(input.Credentials) }()
	run, ok := d.prepareAction(w, r, action, &input)
	if !ok {
		return
	}
	ssh, sudo := passwordAction(action)
	passwords, ok := d.bindPasswords(r.Context(), w, &input, ssh, sudo)
	if !ok {
		return
	}
	if action == "agent-state" {
		defer clearPasswords(passwords)
		if !d.agentCheck.TryLock() {
			http.Error(w, "An agent status check is already running.", http.StatusTooManyRequests)
			return
		}
		defer d.agentCheck.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 24*time.Second)
		defer cancel()
		result, err := run(discovery.WithPasswords(ctx, passwords))
		if err != nil {
			if field := rejectedPassword(err); field != "" {
				w.Header().Set("X-ServerUpdateOps-Rejected-Password", field)
			}
			http.Error(w, updateError(err), http.StatusBadGateway)
			return
		}
		writeJSON(w, result)
		return
	}
	d.submit(w, action, run, passwords)
}

func (d *dashboard) maintenanceStatus(w http.ResponseWriter, action string) {
	switch action {
	case "agents":
		inventory, err := d.app.Inventory()
		if err != nil {
			http.Error(w, "Host agent inventory is unavailable.", http.StatusInternalServerError)
			return
		}
		ready := make([]string, 0)
		for _, host := range inventory.Hosts {
			if d.app.HasHostAgent(host.PlanTarget()) {
				ready = append(ready, host.ID)
			}
		}
		writeJSON(w, ready)
	case "operation":
		writeJSON(w, d.operations.current())
	case "activity":
		d.activity(w)
	case "docker-history":
		records, err := d.app.DockerUpdates()
		if err != nil {
			http.Error(w, updateError(err), http.StatusInternalServerError)
			return
		}
		slices.Reverse(records)
		writeJSON(w, records)
	case "projects":
		projects, err := d.app.ComposeProjects()
		if err != nil {
			http.Error(w, updateError(err), http.StatusInternalServerError)
			return
		}
		writeJSON(w, projects)
	case "history":
		apt, err := d.app.Rollouts()
		if err != nil {
			http.Error(w, updateError(err), http.StatusInternalServerError)
			return
		}
		compose, err := d.app.ComposeRollouts()
		if err != nil {
			http.Error(w, updateError(err), http.StatusInternalServerError)
			return
		}
		slices.Reverse(apt)
		slices.Reverse(compose)
		writeJSON(w, struct {
			APT     []app.Rollout        `json:"apt"`
			Compose []app.ComposeRollout `json:"compose"`
		}{apt, compose})
	}
}

func (d *dashboard) prepareAction(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	switch action {
	case "agent-compose-stack-update":
		return d.prepareComposeStack(w, r, passwords)
	case "agent-state", "agent-install", "agent-reenroll", "agent-latest", "agent-apt-refresh", "agent-apt-upgrade", "agent-apt-upgrade-selected", "agent-apt-fix", "agent-image-readiness", "agent-image-update":
		return d.prepareAgent(w, r, action, passwords)
	case "apt-helper-install":
		return d.prepareHelperInstall(w, r, passwords)
	case "apt-helper-setup":
		return d.prepareHelperSetup(w, r, passwords)
	case "apt-list-updates":
		return d.prepareAPTUpdates(w, r, passwords)
	case "apt-fix-check", "apt-fix-plan":
		return d.prepareAPTFix(w, r, action, passwords)
	case "docker-inventory", "docker-check-all", "docker-check-update", "docker-compare", "docker-find-tags":
		return d.prepareDockerUpdates(w, r, action, passwords)
	case "docker-access-review", "docker-access-grant":
		return d.prepareDockerAccess(w, r, action, passwords)
	case "docker-plan", "docker-approve", "docker-start", "docker-reconcile", "docker-show":
		return d.prepareDockerRollout(w, r, action, passwords)
	}

	if action == "vendor-refresh" {
		input := struct {
			*operationPasswords
			HostID       string `json:"host_id"`
			Registration string `json:"registration,omitempty"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 1024, &input) {
			return nil, false
		}
		if input.HostID == "" {
			http.Error(w, "Select a registered server.", http.StatusBadRequest)
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			if err := d.checkHostRegistration(input.HostID, input.Registration); err != nil {
				return nil, err
			}
			return d.refreshVendor(ctx, input.HostID)
		}, true
	}
	transport, ok := d.transport.(updateTransport)
	if !ok {
		http.Error(w, "Update transport is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}

	switch action {
	case "apt-plan":
		input := struct {
			*operationPasswords
			HostID       string             `json:"host_id"`
			Registration string             `json:"registration,omitempty"`
			Target       *app.PlanTarget    `json:"target,omitempty"`
			Package      string             `json:"package"`
			SecurityOnly bool               `json:"security_only"`
			Execution    *app.ExecutionSpec `json:"execution,omitempty"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 4096, &input) {
			return nil, false
		}
		if input.Target != nil && (input.Execution != nil || input.HostID != "") {
			http.Error(w, "Choose assisted planning or explicit execution fields.", http.StatusBadRequest)
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			if input.Target != nil {
				return d.app.CreateAssistedAPTPlan(ctx, *input.Target, input.Package, input.SecurityOnly, transport)
			}
			if err := d.checkHostRegistration(input.HostID, input.Registration); err != nil {
				return nil, err
			}
			return d.app.CreatePlanWithExecution(ctx, input.HostID, input.Package, input.SecurityOnly, input.Execution, transport)
		}, true
	case "apt-preview", "apt-start":
		input := struct {
			*operationPasswords
			Digests []string `json:"digests"`
			Confirm string   `json:"confirm,omitempty"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 4096, &input) {
			return nil, false
		}
		if len(input.Digests) < 1 || len(input.Digests) > 32 || slices.ContainsFunc(input.Digests, func(id string) bool {
			return !rolloutwire.ValidDigest(id)
		}) || (action == "apt-start" && !rolloutwire.ValidDigest(input.Confirm)) {
			http.Error(w, "Enter one canary digest and up to 31 follower digests. Confirm the full reviewed rollout ID to start.", http.StatusBadRequest)
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			preview, err := d.app.PreviewRollout(input.Digests)
			if err != nil || action == "apt-preview" {
				return preview, err
			}
			if preview.ID != input.Confirm {
				return nil, errUpdateConfirmation
			}
			job, err := d.app.StartRollout(ctx, input.Digests, transport)
			return d.aptOutcome(job, err)
		}, true
	case "compose-register":
		input := struct {
			*operationPasswords
			HostID       string   `json:"host_id"`
			Registration string   `json:"registration,omitempty"`
			Project      string   `json:"project"`
			Directory    string   `json:"directory"`
			Files        []string `json:"files"`
			Replace      bool     `json:"replace"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 8192, &input) {
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			if err := d.checkHostRegistration(input.HostID, input.Registration); err != nil {
				return nil, err
			}
			host, err := d.app.Host(input.HostID)
			if err != nil {
				return nil, err
			}
			var inspector app.ComposeInspector = transport
			if d.app.HasHostAgent(host.PlanTarget()) {
				client, err := d.hostAgentClient(ctx, host)
				if err != nil {
					return nil, err
				}
				inspector = client
			}
			return d.app.RegisterCompose(ctx, input.HostID, input.Project, input.Directory, input.Files, input.Replace, inspector)
		}, true
	case "compose-plan":
		input := struct {
			*operationPasswords
			HostID       string `json:"host_id"`
			Registration string `json:"registration,omitempty"`
			Project      string `json:"project"`
			Container    string `json:"container"`
			Image        string `json:"image"`
			TokenOrigin  string `json:"token_origin,omitempty"`
		}{operationPasswords: passwords}
		if !readOperationJSON(w, r, 4096, &input) {
			return nil, false
		}
		client, ok := d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
		return func(ctx context.Context) (any, error) {
			if err := d.checkHostRegistration(input.HostID, input.Registration); err != nil {
				return nil, err
			}
			return d.app.CreateComposePlan(ctx, input.HostID, input.Project, input.Container, input.Image, transport, client)
		}, true
	default:
		return d.referenceAction(w, r, action, transport, passwords)
	}
}

func (d *dashboard) checkHostRegistration(id, registration string) error {
	host, err := d.app.Host(id)
	if err != nil {
		return err
	}
	if host.Registration != registration {
		return app.ErrHostEdited
	}
	return nil
}

func (d *dashboard) registryClient(w http.ResponseWriter, value string) (registry.Resolver, bool) {
	origin, err := registry.ParseTokenOrigin(value)
	if err != nil {
		http.Error(w, "Enter an HTTPS token issuer origin.", http.StatusBadRequest)
		return nil, false
	}
	return d.registryFor(origin), true
}

func (d *dashboard) referenceAction(w http.ResponseWriter, r *http.Request, action string, transport updateTransport, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		ID          string `json:"id"`
		Confirm     string `json:"confirm,omitempty"`
		TokenOrigin string `json:"token_origin,omitempty"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 1024, &input) {
		return nil, false
	}
	if !rolloutwire.ValidDigest(input.ID) {
		http.Error(w, "Enter the complete lowercase SHA-256 reference.", http.StatusBadRequest)
		return nil, false
	}
	switch action {
	case "apt-approve", "apt-continue", "compose-approve", "compose-start", "compose-rollback":
		if input.Confirm != input.ID {
			http.Error(w, errUpdateConfirmation.Error(), http.StatusBadRequest)
			return nil, false
		}
	}
	var resolver registry.Resolver
	if action == "compose-approve" || action == "compose-start" {
		var ok bool
		resolver, ok = d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
	}
	return func(ctx context.Context) (any, error) {
		switch action {
		case "apt-show":
			return d.app.Plan(input.ID)
		case "apt-approve":
			return d.app.ApprovePlan(ctx, input.ID, transport)
		case "apt-status":
			return d.app.RolloutStatus(input.ID)
		case "apt-reconcile":
			job, err := d.app.ReconcileRollout(ctx, input.ID, transport)
			return d.aptOutcome(job, err)
		case "apt-continue":
			job, err := d.app.ContinueRollout(ctx, input.ID, transport)
			return d.aptOutcome(job, err)
		case "compose-show":
			return d.app.ComposePlan(input.ID)
		case "compose-approve":
			return d.app.ApproveComposePlan(ctx, input.ID, transport, resolver)
		case "compose-start":
			job, err := d.app.StartComposeRollout(ctx, input.ID, transport, resolver)
			return d.composeOutcome(job, err)
		case "compose-status":
			return d.app.ComposeRolloutStatus(input.ID)
		case "compose-reconcile":
			job, err := d.app.ReconcileComposeRollout(ctx, input.ID, transport)
			return d.composeOutcome(job, err)
		case "compose-rollback":
			job, err := d.app.RollbackComposeRollout(ctx, input.ID, transport)
			return d.composeOutcome(job, err)
		default:
			return nil, errors.New("unrecognized update action")
		}
	}, true
}

func (d *dashboard) aptOutcome(job app.Rollout, err error) (any, error) {
	if err == nil {
		return job, nil
	}
	if saved, readErr := d.app.RolloutStatus(job.ID); readErr == nil {
		return saved, err
	}
	return nil, err
}

func (d *dashboard) composeOutcome(job app.ComposeRollout, err error) (any, error) {
	if err == nil {
		return job, nil
	}
	if saved, readErr := d.app.ComposeRolloutStatus(job.PlanDigest); readErr == nil {
		return saved, err
	}
	return nil, err
}

var errUpdateConfirmation = errors.New("The exact reviewed reference is required for confirmation.")

func updateError(err error) string {
	var diagnostic discovery.DockerUpdateDiagnostic
	var composeDiagnostic discovery.ComposeModelDiagnostic
	var agentErr discovery.AgentError
	var detail string
	switch {
	case errors.As(err, &diagnostic):
		detail = diagnostic.Error()
	case errors.As(err, &composeDiagnostic):
		detail = composeDiagnostic.Error()
	case errors.As(err, &agentErr):
		detail = agentErr.Error()
	}
	if detail != "" {
		if errors.Is(err, app.ErrDockerUpdateUnknown) {
			return app.ErrDockerUpdateUnknown.Error() + ". " + detail
		}
		return detail
	}
	var issuerErr registry.TokenOriginError
	if errors.As(err, &issuerErr) {
		return issuerErr.Error()
	}
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, local.ErrStoreAbsent):
		return "The referenced record was not found in local state."
	case errors.Is(err, intelligence.ErrStale), errors.Is(err, app.ErrIntelligenceReplay):
		return "The vendor data is stale or older than the active snapshot. Existing data was preserved."
	case errors.Is(err, intelligence.ErrVendor), errors.Is(err, intelligence.ErrScope):
		return "The official vendor data could not be fetched or validated. Existing data was preserved."
	case errors.Is(err, discovery.ErrDockerSocket):
		return "SSH connected, but the registered user cannot access /var/run/docker.sock. Check Docker access for that same account on the target."
	case errors.Is(err, discovery.ErrSimulationScope):
		return "APT did not confirm an upgrade of only the selected package. Plans require a single upgrade with no other installations, removals or configurations."
	case errors.Is(err, discovery.ErrHelperInstall):
		return discovery.ErrHelperInstall.Error()
	case errors.Is(err, discovery.ErrAgentInstall) && errors.Is(err, discovery.ErrSudoAuth):
		return "Sudo did not authorize agent installation. Check the administrator password and the target's sudo policy."
	case errors.Is(err, discovery.ErrSudoAuth):
		return "Sudo authentication or the APT helper handshake failed. Check the password and helper setup. Reconcile a paused rollout before continuing."
	case errors.Is(err, app.ErrRolloutPaused):
		return app.ErrRolloutPaused.Error()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "The operation was interrupted. If a rollout was dispatched, check and reconcile it before making further changes."
	}
	for _, known := range updateErrors {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return assessmentError(err)
}

var updateErrors = []error{
	errKeyring,
	errSavedPassword,
	errUpdateConfirmation,
	errUnsupportedVendor,
	errVendorReleaseChanged,
	helperbundle.ErrBundle,
	app.ErrHostEdited,
	app.ErrNoHost,
	app.ErrPlanDigest,
	app.ErrPlanExpired,
	app.ErrPlanDrift,
	app.ErrPlanPackage,
	app.ErrPlanExecution,
	app.ErrPlanSource,
	app.ErrPlanNotReady,
	app.ErrFindingChanged,
	app.ErrFindingStale,
	app.ErrFixUnavailable,
	discovery.ErrAPTUpdates,
	discovery.ErrAPTPolicy,
	discovery.ErrPackage,
	discovery.ErrDockerClient,
	discovery.ErrDockerDaemon,
	discovery.ErrDockerAccessSetup,
	discovery.ErrDockerAccessDrift,
	discovery.ErrDockerAccessSudo,
	discovery.ErrDockerAccessCheck,
	errDockerAccessReview,
	discovery.ErrKnownHostKey,
	discovery.ErrAgentUnavailable,
	discovery.ErrAgentInstall,
	discovery.ErrAgentDependency,
	discovery.ErrAgentBusy,
	discovery.ErrAgentBinary,
	discovery.ErrAgentArchitecture,
	discovery.ErrAgentCompanion,
	app.ErrAgentNotEnrolled,
	errAPTAgentReport,
	errAPTAgentPending,
	errAgentDependencyProtocol,
	errAPTDependencyReview,
	errAgentSelectionProtocol,
	errAgentLargeSelectionProtocol,
	errAgentOverrideProtocol,
	errAgentFixProtocol,
	errAgentCandidateDrift,
	errAgentContainerProtocol,
	errAgentComposeMoved,
	errAgentComposePaths,
	errAgentComposeDirectory,
	errAgentComposeIdentity,
	errComposeStackMembership,
	errComposeStackProtocol,
	errComposeStackStopped,
	errAgentImageUnverified,
	errImageStopped,
	errImageHealth,
	errComposeScaled,
	errComposeModel,
	discovery.ErrDockerLimit,
	discovery.ErrDockerStale,
	app.ErrDockerPlatform,
	app.ErrDockerContainer,
	app.ErrDockerUpdateApproval,
	app.ErrDockerUpdateDrift,
	app.ErrDockerUpdatePending,
	app.ErrDockerUpdateUnknown,
	app.ErrDockerUpdateRestored,
	discovery.ErrDockerUpdate,
	registry.ErrTagVersion,
	registry.ErrNotFound,
	registry.ErrPlatform,
	registry.ErrIntegrity,
	app.ErrRolloutApproval,
	app.ErrRolloutFailed,
	app.ErrRolloutExists,
	app.ErrRolloutMissing,
	app.ErrComposeMissing,
	app.ErrComposeExists,
	app.ErrComposeDrift,
	app.ErrComposeMember,
	app.ErrComposePinnedImage,
	app.ErrComposeBaseline,
	app.ErrComposeNoChange,
	app.ErrComposePlanDrift,
	app.ErrComposeApproval,
	app.ErrComposeRolloutExists,
	app.ErrComposeRolloutMissing,
	app.ErrComposeRolloutUnknown,
	app.ErrComposeRolloutHealth,
	app.ErrComposeRollback,
	discovery.ErrPackage,
	discovery.ErrSimulationScope,
	registry.ErrTokenOrigin,
	registry.ErrReference,
	registry.ErrAuth,
	discovery.ErrComposeFiles,
	discovery.ErrComposeTransaction,
}
