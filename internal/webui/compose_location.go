package webui

import (
	"context"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func (d *dashboard) reviewAgentComposeProject(ctx context.Context, host app.Host, snapshot discovery.DockerSnapshot,
	container discovery.DockerContainer, inspector app.ComposeInspector) (app.ComposeProject, bool, error) {
	if container.ComposeService == "" {
		return app.ComposeProject{}, false, app.ErrComposeMember
	}
	if !discovery.ValidComposeDirectory(container.ComposeDirectory) {
		return app.ComposeProject{}, false, errAgentComposeDirectory
	}
	projects, err := d.app.ComposeProjects()
	if err != nil {
		return app.ComposeProject{}, false, err
	}
	for _, registered := range projects.Projects {
		if registered.HostID != host.ID || registered.HostRegistration != host.Registration || registered.Name != container.ComposeProject {
			continue
		}
		if composeLocationChanged(registered, container) {
			return app.ComposeProject{}, false, errAgentComposeMoved
		}
		if !registered.MatchesContainerFiles(container) {
			return app.ComposeProject{}, false, errAgentComposeIdentity
		}
		files := make([]string, 0, len(registered.Files))
		for _, file := range registered.Files {
			files = append(files, file.Path)
		}
		observed, err := inspector.InspectComposeFiles(ctx, host.Destination, host.Bastion, registered.Directory, files)
		if err != nil {
			return app.ComposeProject{}, false, err
		}
		if !reflect.DeepEqual(registered.ComposeFiles, observed) {
			return app.ComposeProject{}, false, app.ErrComposeDrift
		}
		return registered, true, nil
	}

	project := app.ComposeProject{HostID: host.ID, HostRegistration: host.Registration, Name: container.ComposeProject}
	directory := container.ComposeDirectory
	files := strings.Split(container.ComposeFiles, ",")
	if discovery.ValidComposePaths(directory, files) {
		project.ComposeFiles, err = inspector.InspectComposeFiles(ctx, host.Destination, host.Bastion, directory, files)
		return project, false, err
	}
	if container.ComposeRegistration == "" {
		return app.ComposeProject{}, false, errAgentComposePaths
	}

	// A previously managed container can record "-" instead of file names.
	// Only accept recovered files whose verified fingerprint matches its
	// existing registration for this host, location and Compose project.
	var candidates [][]string
	for _, member := range snapshot.Containers {
		if member.ComposeProject == container.ComposeProject && member.ComposeDirectory == directory {
			candidate := strings.Split(member.ComposeFiles, ",")
			if discovery.ValidComposePaths(directory, candidate) && !slices.ContainsFunc(candidates, func(files []string) bool { return slices.Equal(files, candidate) }) {
				candidates = append(candidates, candidate)
				if len(candidates) == 4 {
					break
				}
			}
		}
	}
	for _, name := range []string{"compose.yaml", "compose.yml", "compose.json", "docker-compose.yaml", "docker-compose.yml"} {
		candidates = append(candidates, []string{path.Join(directory, name)})
	}
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return app.ComposeProject{}, false, err
		}
		project.ComposeFiles, err = inspector.InspectComposeFiles(ctx, host.Destination, host.Bastion, directory, candidate)
		if err == nil && project.ModelRequest(container.ComposeService).Registration == container.ComposeRegistration {
			return project, false, nil
		}
	}
	return app.ComposeProject{}, false, errAgentComposeIdentity
}
