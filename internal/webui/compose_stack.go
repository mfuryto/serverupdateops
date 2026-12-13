package webui

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const maxComposeStackServices = 16

var (
	errComposeStackMembership = errors.New("Select distinct running services in the same Compose project. Configured health checks must pass and scaled services require individual review")
	errComposeStackProtocol   = errors.New("Choose Update agent before running a Compose stack update")
	errComposeStackStopped    = errors.New("The Compose update stopped. Review the service results before continuing")
)

type composeStackSelection struct {
	Container   string `json:"container"`
	Image       string `json:"image"`
	TokenOrigin string `json:"token_origin,omitempty"`
}

type composeStackService struct {
	Container string               `json:"container"`
	Service   string               `json:"service,omitempty"`
	Image     string               `json:"image"`
	State     string               `json:"state"`
	Stage     agentwire.ImageStage `json:"stage,omitempty"`
	Detail    string               `json:"detail,omitempty"`
	Receipt   *app.ComposeRollout  `json:"receipt,omitempty"`
}

type composeStackResult struct {
	Target    app.PlanTarget         `json:"target"`
	Project   string                 `json:"project"`
	Services  []composeStackService  `json:"services"`
	Inventory *dockerUpdateInventory `json:"inventory,omitempty"`
}

func (d *dashboard) prepareComposeStack(w http.ResponseWriter, r *http.Request, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target   app.PlanTarget          `json:"target"`
		Project  string                  `json:"project"`
		Services []composeStackSelection `json:"services"`
		Approved bool                    `json:"approved"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 32768, &input) {
		return nil, false
	}
	if !input.Approved {
		http.Error(w, "Approve the exact images for the selected Compose services.", http.StatusForbidden)
		return nil, false
	}
	if input.Project == "" || len(input.Project) > 63 || len(input.Services) == 0 || len(input.Services) > maxComposeStackServices {
		http.Error(w, "Select 1 to 16 services in one Compose project.", http.StatusBadRequest)
		return nil, false
	}
	seen := make(map[string]bool, len(input.Services))
	resolvers := make([]registry.Resolver, len(input.Services))
	for i, selection := range input.Services {
		ref, err := registry.ParseReference(selection.Image)
		if !rolloutwire.ValidDigest(selection.Container) || seen[selection.Container] || err != nil || !registry.ValidDigest(ref.Selector) {
			http.Error(w, "Each selected container requires a distinct ID and an exact image digest.", http.StatusBadRequest)
			return nil, false
		}
		seen[selection.Container] = true
		var ok bool
		if resolvers[i], ok = d.registryClient(w, selection.TokenOrigin); !ok {
			return nil, false
		}
	}
	return func(ctx context.Context) (any, error) {
		host, err := d.reviewedMaintenanceHost(input.Target)
		if err != nil {
			return nil, err
		}
		client, err := d.hostAgentClient(ctx, host)
		if err != nil {
			return nil, err
		}
		var protocol string
		if err := client.Call(ctx, "ping", nil, &protocol); err != nil {
			return nil, err
		}
		if protocol != agentwire.ProtocolV9 && protocol != agentwire.ProtocolV10 && protocol != agentwire.ProtocolV11 && protocol != agentwire.ProtocolV12 && protocol != agentwire.ProtocolV13 {
			return nil, errComposeStackProtocol
		}
		result, err := d.runComposeStack(ctx, host, input.Project, input.Services, resolvers, client, protocol == agentwire.ProtocolV13)
		for _, service := range result.Services {
			if service.Receipt != nil {
				if inventory, refreshErr := d.dockerUpdateInventory(ctx, input.Target, client); refreshErr == nil {
					inventory.Agent, result.Inventory = true, &inventory
				}
				break
			}
		}
		return result, err
	}, true
}

func (d *dashboard) runComposeStack(ctx context.Context, host app.Host, project string, selections []composeStackSelection,
	resolvers []registry.Resolver, client app.ComposeExecutionTransport, allowNoHealthcheck bool) (composeStackResult, error) {
	result := composeStackResult{Target: host.PlanTarget(), Project: project, Services: make([]composeStackService, len(selections))}
	for i, selection := range selections {
		result.Services[i] = composeStackService{Container: selection.Container, Image: selection.Image, State: "pending"}
	}
	snapshot, err := client.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return result, err
	}
	byID := make(map[string]discovery.DockerContainer, len(snapshot.Containers))
	counts := make(map[string]int)
	for _, container := range snapshot.Containers {
		byID[container.ID] = container
		if container.ComposeProject == project {
			counts[container.ComposeService]++
		}
	}
	for i, selection := range selections {
		container := byID[selection.Container]
		result.Services[i].Service = container.ComposeService
		if container.ComposeProject != project || container.ComposeService == "" || counts[container.ComposeService] != 1 ||
			!discovery.DockerReadyForUpdate(container.State, container.Health) {
			result.Services[i].State = "blocked"
			return result, errComposeStackMembership
		}
		if !allowNoHealthcheck && discovery.DockerHealthcheckAbsent(container.Health) {
			result.Services[i].State, result.Services[i].Detail = "blocked", updateError(errAgentContainerProtocol)
			return result, errAgentContainerProtocol
		}
	}
	report := func() {
		if publish, ok := ctx.Value(composeProgressKey{}).(func(composeStackResult)); ok {
			current := result
			current.Services = slices.Clone(result.Services)
			publish(current)
		}
	}
	report()
	if err := d.ensureAgentComposeProject(ctx, host, snapshot, byID[selections[0].Container], client); err != nil {
		return result, err
	}
	plans := make([]string, len(selections))
	for i, selection := range selections {
		service := &result.Services[i]
		service.State = "checking"
		report()
		check, err := app.CheckDockerUpdate(ctx, host, selection.Container, client, resolvers[i])
		if err == nil {
			var current string
			current, _, err = agentCandidateImage(check)
			if err == nil && current != selection.Image {
				err = errAgentCandidateDrift
			}
		}
		if err == nil {
			var draft app.ComposePlanRecord
			draft, err = d.app.CreateComposePlan(ctx, host.ID, project, selection.Container, selection.Image, client, resolvers[i])
			if err == nil && draft.Plan.Evidence.Target != result.Target {
				err = app.ErrHostEdited
			}
			plans[i] = draft.Digest
		}
		if err != nil {
			service.State, service.Detail = "blocked", updateError(err)
			return result, err
		}
		service.State = "ready"
		report()
	}
	for i, digest := range plans {
		if _, err := d.app.ApproveComposePlan(ctx, digest, client, resolvers[i]); err != nil {
			result.Services[i].State, result.Services[i].Detail = "blocked", updateError(err)
			return result, err
		}
	}
	for i := range result.Services {
		result.Services[i].State = "pending"
	}
	for i, digest := range plans {
		service := &result.Services[i]
		service.State = "applying"
		report()
		transport := client
		if agent, ok := client.(discovery.AgentClient); ok {
			agent.ImageProgress = func(stage agentwire.ImageStage) {
				service.Stage = stage
				report()
			}
			transport = agent
		}
		receipt, err := d.rolloutAgentComposePlan(ctx, digest, transport, resolvers[i])
		service.Stage = ""
		if receipt.PlanDigest != "" {
			service.Receipt, service.State = &receipt, receipt.State
		} else {
			service.State = "blocked"
		}
		if err != nil {
			service.Detail = updateError(err)
			return result, err
		}
		report()
		if service.State != "verified" {
			return result, errComposeStackStopped
		}
	}
	return result, nil
}
