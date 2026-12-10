package webui

import (
	"context"
	"net/http"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type dockerUpdateRow struct {
	Container    discovery.DockerContainer `json:"container"`
	Suggested    string                    `json:"suggested,omitempty"`
	ComposeReady bool                      `json:"compose_registered"`
}

type dockerUpdateInventory struct {
	Target app.PlanTarget    `json:"target"`
	Images []dockerUpdateRow `json:"images"`
	Agent  bool              `json:"agent,omitempty"`
}

type dockerUpdateComparison struct {
	Target      app.PlanTarget      `json:"target"`
	Comparison  app.ImageComparison `json:"comparison"`
	DigestImage string              `json:"digest_image"`
}

type dockerUpdateCheck struct {
	Target app.PlanTarget `json:"target"`
	app.DockerUpdateCheck
	DigestImage string `json:"digest_image,omitempty"`
	Tracked     bool   `json:"tracked"`
}

func (d *dashboard) prepareDockerUpdates(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target      app.PlanTarget `json:"target"`
		Container   string         `json:"container,omitempty"`
		Image       string         `json:"image,omitempty"`
		TokenOrigin string         `json:"token_origin,omitempty"`
	}{operationPasswords: passwords}
	if !readOperationJSON(w, r, 4096, &input) {
		return nil, false
	}
	transport, ok := d.transport.(app.DockerInspector)
	if !ok {
		http.Error(w, "Docker inventory is unavailable.", http.StatusServiceUnavailable)
		return nil, false
	}
	var ref registry.Reference
	var resolver registry.Resolver
	if action == "docker-check-update" {
		if !rolloutwire.ValidDigest(input.Container) || input.Image != "" {
			http.Error(w, "Select a container to check its tracked image.", http.StatusBadRequest)
			return nil, false
		}
		resolver, ok = d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
	} else if action == "docker-compare" || action == "docker-find-tags" {
		var err error
		ref, err = registry.ParseReference(input.Image)
		if err != nil || !rolloutwire.ValidDigest(input.Container) {
			http.Error(w, "Select an observed container and enter an explicit registry image reference.", http.StatusBadRequest)
			return nil, false
		}
		resolver, ok = d.registryClient(w, input.TokenOrigin)
		if !ok {
			return nil, false
		}
	}
	return func(ctx context.Context) (any, error) {
		host, err := d.app.Host(input.Target.HostID)
		if err != nil {
			return nil, err
		}
		if host.Destination != input.Target.Destination || host.Bastion != input.Target.Bastion {
			return nil, app.ErrHostEdited
		}
		observer := transport
		agent := d.app.HasHostAgent(input.Target)
		if agent {
			client, err := d.hostAgentClient(ctx, host)
			if err != nil {
				return nil, err
			}
			observer = client
		}
		if action == "docker-check-update" {
			check, err := app.CheckDockerUpdate(ctx, host, input.Container, observer, resolver)
			if err != nil {
				return nil, err
			}
			result := dockerUpdateCheck{Target: input.Target, DockerUpdateCheck: check, Tracked: true}
			if check.Comparison != nil {
				ref, err := registry.ParseReference(check.Comparison.RegistryReference)
				if err != nil {
					return nil, err
				}
				result.DigestImage = ref.Registry + "/" + ref.Repository + "@" + check.Comparison.Registry.ManifestDigest
			}
			return result, nil
		}
		if action == "docker-find-tags" {
			lister, ok := resolver.(registry.TagLister)
			if !ok {
				return nil, registry.ErrRegistry
			}
			finding, err := app.FindDockerTags(ctx, host, input.Container, input.Image, observer, resolver, lister)
			if err != nil {
				return nil, err
			}
			return struct {
				Target app.PlanTarget      `json:"target"`
				Tags   app.DockerTagResult `json:"tags"`
			}{input.Target, finding}, nil
		}
		if action == "docker-compare" {
			comparison, err := app.CompareDockerImageAt(ctx, host, input.Container, input.Image, ref, observer, resolver)
			if err != nil {
				return nil, err
			}
			return dockerUpdateComparison{input.Target, comparison, ref.Registry + "/" + ref.Repository + "@" + comparison.Registry.ManifestDigest}, nil
		}
		inventory, err := d.dockerUpdateInventory(ctx, input.Target, observer)
		inventory.Agent = agent
		return inventory, err
	}, true
}

func (d *dashboard) dockerUpdateInventory(ctx context.Context, target app.PlanTarget, transport app.DockerInspector) (dockerUpdateInventory, error) {
	snapshot, err := transport.InspectDocker(ctx, target.Destination, target.Bastion)
	if err != nil {
		return dockerUpdateInventory{}, err
	}
	registered, err := d.app.ComposeProjects()
	if err != nil {
		return dockerUpdateInventory{}, err
	}
	projects := make(map[string]bool)
	for _, project := range registered.Projects {
		if project.HostID == target.HostID {
			projects[project.Name] = true
		}
	}
	rows := make([]dockerUpdateRow, 0, len(snapshot.Containers))
	for _, container := range snapshot.Containers {
		suggested, _ := app.DockerTrackingReference(container.ImageReference, container.TrackingImage)
		rows = append(rows, dockerUpdateRow{container, suggested, projects[container.ComposeProject]})
	}
	return dockerUpdateInventory{Target: target, Images: rows}, nil
}
