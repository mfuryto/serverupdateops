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
}

type dockerUpdateComparison struct {
	Target      app.PlanTarget      `json:"target"`
	Comparison  app.ImageComparison `json:"comparison"`
	DigestImage string              `json:"digest_image"`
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
	if action == "docker-compare" || action == "docker-find-tags" {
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
		if action == "docker-find-tags" {
			lister, ok := resolver.(registry.TagLister)
			if !ok {
				return nil, registry.ErrRegistry
			}
			finding, err := app.FindDockerTags(ctx, host, input.Container, input.Image, transport, resolver, lister)
			if err != nil {
				return nil, err
			}
			return struct {
				Target app.PlanTarget      `json:"target"`
				Tags   app.DockerTagResult `json:"tags"`
			}{input.Target, finding}, nil
		}
		if action == "docker-compare" {
			comparison, err := app.CompareDockerImageAt(ctx, host, input.Container, input.Image, ref, transport, resolver)
			if err != nil {
				return nil, err
			}
			return dockerUpdateComparison{input.Target, comparison, ref.Registry + "/" + ref.Repository + "@" + comparison.Registry.ManifestDigest}, nil
		}
		snapshot, err := transport.InspectDocker(ctx, host.Destination, host.Bastion)
		if err != nil {
			return nil, err
		}
		registered, err := d.app.ComposeProjects()
		if err != nil {
			return nil, err
		}
		projects := make(map[string]bool)
		for _, project := range registered.Projects {
			if project.HostID == host.ID {
				projects[project.Name] = true
			}
		}
		rows := make([]dockerUpdateRow, 0, len(snapshot.Containers))
		for _, container := range snapshot.Containers {
			suggested, _ := app.DockerTrackingReference(container.ImageReference, container.TrackingImage)
			rows = append(rows, dockerUpdateRow{container, suggested, projects[container.ComposeProject]})
		}
		return dockerUpdateInventory{input.Target, rows}, nil
	}, true
}
