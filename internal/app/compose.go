package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const composeFile = "compose-projects.json"

var (
	projectName       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	ErrComposeExists  = errors.New("Compose project is already registered")
	ErrComposeMissing = errors.New("Compose project is not registered")
	ErrComposeDrift   = errors.New("registered Compose files changed; review and replace the registration")
	ErrComposeMember  = errors.New("container does not have unambiguous registered Compose membership")
)

type ComposeProject struct {
	HostID           string `json:"host_id"`
	Name             string `json:"project"`
	HostRegistration string `json:"host_registration,omitempty"`
	discovery.ComposeFiles
}

type ComposeProjects struct {
	SchemaVersion int              `json:"schema_version"`
	Projects      []ComposeProject `json:"projects"`
}

type ComposeInspector interface {
	InspectComposeFiles(context.Context, string, string, string, []string) (discovery.ComposeFiles, error)
}

func (a App) RegisterCompose(ctx context.Context, id, project, directory string, files []string, replace bool, transport ComposeInspector) (ComposeProject, error) {
	if !projectName.MatchString(project) || !discovery.ValidComposePaths(directory, files) {
		return ComposeProject{}, discovery.ErrComposeFiles
	}
	host, err := a.Host(id)
	if err != nil {
		return ComposeProject{}, err
	}
	evidence, err := transport.InspectComposeFiles(ctx, host.Destination, host.Bastion, directory, files)
	if err != nil {
		return ComposeProject{}, err
	}
	entry := ComposeProject{HostID: id, Name: project, HostRegistration: host.Registration, ComposeFiles: evidence}
	if !validComposeProject(entry) {
		return ComposeProject{}, discovery.ErrComposeFiles
	}
	err = a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		inventory, err := readInventory(tx)
		if err != nil {
			return err
		}
		hostIndex, found := slices.BinarySearchFunc(inventory.Hosts, host.ID, compareHostID)
		if !found {
			return ErrNoHost
		}
		current := inventory.Hosts[hostIndex]
		if current.PlanTarget() != host.PlanTarget() {
			return ErrHostEdited
		}
		set, err := readComposeProjects(tx)
		if err != nil {
			return err
		}
		index, found := slices.BinarySearchFunc(set.Projects, entry, compareProjects)
		switch {
		case found && replace:
			set.Projects[index] = entry
		case found:
			return ErrComposeExists
		case replace:
			return ErrComposeMissing
		default:
			set.Projects = slices.Insert(set.Projects, index, entry)
		}
		return write(tx, composeFile, set)
	})
	return entry, err
}

func (a App) ComposeProjects() (ComposeProjects, error) {
	var result ComposeProjects
	err := a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		var err error
		result, err = readComposeProjects(tx)
		if err != nil {
			return err
		}
		inventory, err := readInventory(tx)
		if err != nil {
			return err
		}
		result.Projects = slices.DeleteFunc(result.Projects, func(project ComposeProject) bool {
			index, found := slices.BinarySearchFunc(inventory.Hosts, project.HostID, compareHostID)
			return !found || inventory.Hosts[index].Registration != project.HostRegistration
		})
		return nil
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		return emptyProjects(), nil
	}
	return result, err
}

func readComposeProjects(tx local.Tx) (ComposeProjects, error) {
	data, err := tx.Read(composeFile)
	if errors.Is(err, os.ErrNotExist) {
		return emptyProjects(), nil
	}
	if err != nil {
		return ComposeProjects{}, err
	}
	fields, version, err := decodeObject(data)
	if err != nil {
		return ComposeProjects{}, err
	}
	if version != SchemaVersion {
		return ComposeProjects{}, ErrVersion
	}
	var result ComposeProjects
	if len(fields) != 2 || json.Unmarshal(data, &result) != nil || result.Projects == nil {
		return ComposeProjects{}, ErrCorrupt
	}
	canonical, err := json.MarshalIndent(result, "", "  ")
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return ComposeProjects{}, ErrCorrupt
	}
	for i, project := range result.Projects {
		if !validComposeProject(project) || (i > 0 && compareProjects(result.Projects[i-1], project) >= 0) {
			return ComposeProjects{}, ErrCorrupt
		}
	}
	return result, nil
}

func validComposeProject(project ComposeProject) bool {
	names := project.fileNames()
	if !target.ValidLabel(project.HostID) || !projectName.MatchString(project.Name) ||
		(project.HostRegistration != "" && !planDigestPattern.MatchString(project.HostRegistration)) ||
		path.Clean(project.Directory) != project.Directory || !discovery.ValidComposePaths(project.Directory, names) {
		return false
	}
	seen := make(map[string]bool, len(names))
	for _, file := range project.Files {
		if seen[file.Path] || path.Clean(file.Path) != file.Path || len(file.SHA256) != 64 || strings.ContainsFunc(file.SHA256, func(r rune) bool {
			return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
		}) {
			return false
		}
		seen[file.Path] = true
	}
	return true
}

func emptyProjects() ComposeProjects {
	return ComposeProjects{SchemaVersion: SchemaVersion, Projects: []ComposeProject{}}
}

func compareProjects(a, b ComposeProject) int {
	if host := strings.Compare(a.HostID, b.HostID); host != 0 {
		return host
	}
	if name := strings.Compare(a.Name, b.Name); name != 0 {
		return name
	}
	return strings.Compare(a.HostRegistration, b.HostRegistration)
}

func (p ComposeProject) fileNames() []string {
	names := make([]string, 0, len(p.Files))
	for _, file := range p.Files {
		names = append(names, file.Path)
	}
	return names
}

// MatchesContainerFiles accepts the registered files or the registration
// fingerprint attached when ServerUpdateOps runs a verified Compose model.
func (p ComposeProject) MatchesContainerFiles(container discovery.DockerContainer) bool {
	return container.ComposeDirectory == p.Directory &&
		(container.ComposeFiles == strings.Join(p.fileNames(), ",") ||
			(container.ComposeRegistration != "" && container.ComposeRegistration == composeRegistration(p)))
}
