package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type agentUpdateResult struct {
	Target  app.PlanTarget `json:"target"`
	State   string         `json:"state"`
	Detail  string         `json:"detail,omitempty"`
	Receipt any            `json:"receipt,omitempty"`
}

func (d *dashboard) prepareAgent(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target      app.PlanTarget `json:"target"`
		Container   string         `json:"container,omitempty"`
		TokenOrigin string         `json:"token_origin,omitempty"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 4096, &input) {
		return nil, false
	}
	ssh, ok := d.transport.(discovery.SSH)
	if !ok {
		http.Error(w, "The OpenSSH host agent transport is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	var resolver registry.Resolver
	if action == "agent-image-update" {
		if !rolloutwire.ValidDigest(input.Container) {
			http.Error(w, "Select an observed container.", http.StatusBadRequest)
			return nil, false
		}
		resolver, ok = d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
	}
	return func(ctx context.Context) (any, error) {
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
		enrolled, err := d.app.HostAgent(input.Target, key, action == "agent-install")
		if err != nil {
			return nil, err
		}
		client := discovery.AgentClient{SSH: ssh, Destination: host.Destination, Bastion: host.Bastion, HostKey: key, Key: enrolled.Key}
		result := agentUpdateResult{Target: input.Target}
		switch action {
		case "agent-install", "agent-state":
			var version string
			err := client.Call(ctx, "ping", nil, &version)
			if err != nil && action == "agent-install" {
				if err := ssh.InstallHostAgent(ctx, host.Destination, host.Bastion, key, enrolled.Key); err != nil {
					return nil, err
				}
				err = client.Call(ctx, "ping", nil, &version)
			}
			if err != nil {
				return nil, err
			}
			if version != "serverupdateops-agent-v1" {
				return nil, discovery.ErrAgentUnavailable
			}
			if action == "agent-install" && !enrolled.Installed {
				if err := d.app.MarkHostAgentInstalled(enrolled); err != nil {
					return nil, err
				}
			}
			result.State = "ready"
			return result, nil
		case "agent-latest", "agent-apt-refresh", "agent-apt-upgrade":
			var receipt json.RawMessage
			if err := client.Call(ctx, strings.TrimPrefix(action, "agent-"), nil, &receipt); err != nil {
				return nil, err
			}
			result.State, result.Receipt = "complete", receipt
			return result, nil
		case "agent-image-update":
			return d.runAgentImageUpdate(ctx, host, input.Target, input.Container, client, resolver)
		default:
			return nil, errors.New("unknown agent action")
		}
	}, true
}

func (d *dashboard) hostAgentClient(ctx context.Context, host app.Host) (discovery.AgentClient, error) {
	ssh, ok := d.transport.(discovery.SSH)
	if !ok {
		return discovery.AgentClient{}, discovery.ErrAgentUnavailable
	}
	target := app.PlanTarget{HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion}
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

func (d *dashboard) runAgentImageUpdate(ctx context.Context, host app.Host, target app.PlanTarget, container string,
	client discovery.AgentClient, resolver registry.Resolver) (agentUpdateResult, error) {
	result := agentUpdateResult{Target: target}
	selected, err := client.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return result, err
	}
	var observed discovery.DockerContainer
	for _, entry := range selected.Containers {
		if entry.ID == container {
			observed = entry
			break
		}
	}
	if observed.ID == "" {
		return result, app.ErrDockerContainer
	}
	check, err := app.CheckDockerUpdate(ctx, host, container, client, resolver)
	if err != nil {
		return result, err
	}
	var image, tracking string
	switch {
	case check.Tags != nil:
		image, tracking = check.Tags.PinnedImage, check.Tags.CandidateTag
	case check.Comparison != nil && check.Comparison.ConfigComparison == "match":
		result.State = "current"
		return result, nil
	case check.Comparison != nil && check.Comparison.ManifestComparison == "different":
		tracking = check.Comparison.RegistryReference
		ref, err := registry.ParseReference(tracking)
		if err != nil {
			return result, err
		}
		ref.Selector = check.Comparison.Registry.ManifestDigest
		image = ref.String()
	default:
		return result, errors.New("The current and candidate image could not both be verified")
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
	files := strings.Split(observed.ComposeFiles, ",")
	if !discovery.ValidComposePaths(observed.ComposeDirectory, files) {
		return result, discovery.ErrComposeFiles
	}
	// The agent accepts only protected project files. The registration binds
	// the files identified by the exact, already selected service container.
	_, err = d.app.RegisterCompose(ctx, host.ID, observed.ComposeProject, observed.ComposeDirectory, files, false, client)
	if errors.Is(err, app.ErrComposeExists) {
		_, err = d.app.RegisterCompose(ctx, host.ID, observed.ComposeProject, observed.ComposeDirectory, files, true, client)
	}
	if err != nil {
		return result, err
	}
	draft, err := d.app.CreateComposePlan(ctx, host.ID, observed.ComposeProject, container, image, client, resolver)
	if err != nil {
		return result, err
	}
	if _, err := d.app.ApproveComposePlan(ctx, draft.Digest, client, resolver); err != nil {
		return result, err
	}
	updated, err := d.app.StartComposeRollout(ctx, draft.Digest, client, resolver)
	result.State, result.Receipt = updated.State, updated
	if errors.Is(err, app.ErrComposeRolloutHealth) && updated.State == "unhealthy" {
		rolled, rollbackErr := d.app.RollbackComposeRollout(ctx, draft.Digest, client)
		if rolled.PlanDigest != "" {
			result.State, result.Receipt = rolled.State, rolled
		}
		return result, rollbackErr
	}
	return result, err
}
