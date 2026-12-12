package webui

import (
	"context"
	"errors"
	"reflect"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

type imageReadiness struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

type imageReadinessTransport interface {
	app.ComposeInspector
	app.ComposeModelInspector
	Call(context.Context, string, any, any) error
	RunDockerUpdate(context.Context, string, string, string, discovery.DockerUpdateRequest) (discovery.DockerUpdateRuntime, error)
}

var (
	errImageStopped  = errors.New("Start the container before reviewing an update.")
	errImageHealth   = errors.New("The configured Docker health check must pass before updating.")
	errComposeScaled = errors.New("Review the replica configuration. This workflow requires one container for the service.")
	errComposeModel  = errors.New("The agent could not verify the Compose model. Check that the service renders successfully and uses a supported image-based configuration.")
)

func (d *dashboard) imageReadiness(ctx context.Context, host app.Host, transport imageReadinessTransport, key string,
	snapshot discovery.DockerSnapshot, container discovery.DockerContainer) imageReadiness {
	if err := d.checkImageReadiness(ctx, host, transport, key, snapshot, container); err != nil {
		return imageReadiness{State: "blocked", Detail: updateError(err)}
	}
	return imageReadiness{State: "ready"}
}

func (d *dashboard) checkImageReadiness(ctx context.Context, host app.Host, transport imageReadinessTransport, key string,
	snapshot discovery.DockerSnapshot, container discovery.DockerContainer) error {
	if container.State != "running" {
		return errImageStopped
	}
	if !discovery.DockerReadyForUpdate(container.State, container.Health) {
		return errImageHealth
	}
	if discovery.DockerHealthcheckAbsent(container.Health) {
		var protocol string
		if err := transport.Call(ctx, "ping", nil, &protocol); err != nil {
			return err
		}
		if protocol != agentwire.ProtocolV13 {
			return errAgentContainerProtocol
		}
	}
	if container.ComposeProject != "" {
		for _, member := range snapshot.Containers {
			if member.ID != container.ID && member.ComposeProject == container.ComposeProject &&
				member.ComposeService == container.ComposeService {
				return errComposeScaled
			}
		}
		return d.checkComposeModelReadiness(ctx, host, transport, container)
	}
	updates, err := d.app.DockerUpdates()
	if err != nil {
		return err
	}
	for _, update := range updates {
		if update.Plan.Target == host.PlanTarget() && update.Plan.Baseline.Name == container.Name &&
			(update.State == "dispatching" || update.State == "unknown") {
			return app.ErrDockerUpdatePending
		}
	}
	baseline, err := transport.RunDockerUpdate(ctx, host.Destination, host.Bastion, key, discovery.DockerUpdateRequest{
		Operation: "plan", Name: container.Name, OldID: container.ID, OldConfig: container.ImageID,
	})
	if err != nil {
		return err
	}
	if baseline.ID != container.ID || baseline.Config != container.ImageID ||
		!discovery.DockerReadyForUpdate(baseline.State, baseline.Health) {
		return app.ErrDockerUpdateDrift
	}
	return nil
}

func (d *dashboard) checkComposeModelReadiness(ctx context.Context, host app.Host, transport imageReadinessTransport,
	container discovery.DockerContainer) error {
	projects, err := d.app.ComposeProjects()
	if err != nil {
		return err
	}
	project := app.ComposeProject{HostID: host.ID, HostRegistration: host.Registration, Name: container.ComposeProject}
	directory, files := container.ComposeDirectory, strings.Split(container.ComposeFiles, ",")
	for _, registered := range projects.Projects {
		if registered.HostID != host.ID || registered.HostRegistration != host.Registration || registered.Name != project.Name {
			continue
		}
		if composeLocationChanged(registered, container) {
			return errAgentComposeMoved
		}
		project = registered
		directory = project.Directory
		files = make([]string, 0, len(project.Files))
		for _, file := range project.Files {
			files = append(files, file.Path)
		}
		break
	}
	if !discovery.ValidComposePaths(directory, files) || container.ComposeService == "" {
		return errAgentComposePaths
	}
	observed, err := transport.InspectComposeFiles(ctx, host.Destination, host.Bastion, directory, files)
	if err != nil {
		return err
	}
	if project.Directory != "" && !reflect.DeepEqual(project.ComposeFiles, observed) {
		return app.ErrComposeDrift
	}
	project.ComposeFiles = observed
	_, err = transport.InspectComposeModel(ctx, host.Destination, host.Bastion, project.ModelRequest(container.ComposeService))
	var agentErr discovery.AgentError
	if errors.Is(err, discovery.ErrComposeTransaction) ||
		(errors.As(err, &agentErr) && strings.HasPrefix(agentErr.Detail, discovery.ErrComposeTransaction.Error())) {
		return errComposeModel
	}
	return err
}
