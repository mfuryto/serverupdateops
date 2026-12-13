package webui

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type dockerUpdateRow struct {
	Container           discovery.DockerContainer `json:"container"`
	Suggested           string                    `json:"suggested,omitempty"`
	PreviousComposePath string                    `json:"previous_compose_path,omitempty"`
	ComposeDirectory    string                    `json:"compose_directory,omitempty"`
	ComposeFiles        []string                  `json:"compose_files,omitempty"`
	ComposeReady        bool                      `json:"compose_registered"`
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
	DigestImage string          `json:"digest_image,omitempty"`
	Tracked     bool            `json:"tracked"`
	Status      string          `json:"status"`
	Readiness   *imageReadiness `json:"readiness,omitempty"`
}

type dockerScanEntry struct {
	Status string             `json:"status"`
	Error  string             `json:"error,omitempty"`
	Issuer bool               `json:"issuer,omitempty"`
	Check  *dockerUpdateCheck `json:"check,omitempty"`
}

type dockerUpdateScan struct {
	dockerUpdateInventory
	Checks map[string]dockerScanEntry `json:"checks"`
}

type dockerPreflight func(context.Context, discovery.DockerSnapshot, discovery.DockerContainer) imageReadiness

func (d *dashboard) prepareDockerUpdates(w http.ResponseWriter, r *http.Request, action string, passwords *operationPasswords) (updateAction, bool) {
	input := struct {
		*operationPasswords
		Target      app.PlanTarget `json:"target"`
		Project     string         `json:"project,omitempty"`
		ComposeOnly bool           `json:"compose_only,omitempty"`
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
	if input.Project != "" && (action != "docker-check-all" || len(input.Project) > 63) {
		http.Error(w, "Select a Compose project for a stack update check.", http.StatusBadRequest)
		return nil, false
	}
	if input.ComposeOnly && (action != "docker-check-all" || input.Project != "") {
		http.Error(w, "Select either all Compose projects or one project for the update check.", http.StatusBadRequest)
		return nil, false
	}
	var ref registry.Reference
	var resolver registry.Resolver
	if action == "docker-check-all" {
		if input.Container != "" || input.Image != "" || input.TokenOrigin != "" {
			http.Error(w, "Check all uses the server's tracked images and default registry trust.", http.StatusBadRequest)
			return nil, false
		}
		resolver = d.registryFor("")
	} else if action == "docker-check-update" {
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
		if host.PlanTarget() != input.Target {
			return nil, app.ErrHostEdited
		}
		observer := transport
		agent := d.app.HasHostAgent(input.Target)
		var preflight dockerPreflight
		if agent {
			client, err := d.hostAgentClient(ctx, host)
			if err != nil {
				return nil, err
			}
			observer = client
			preflight = func(ctx context.Context, snapshot discovery.DockerSnapshot, container discovery.DockerContainer) imageReadiness {
				return d.imageReadiness(ctx, host, client, client.HostKey, snapshot, container)
			}
		}
		if action == "docker-check-all" {
			snapshot, err := observer.InspectDocker(ctx, host.Destination, host.Bastion)
			if err != nil {
				return nil, err
			}
			inventory, err := d.dockerRows(input.Target, snapshot)
			if err != nil {
				return nil, err
			}
			inventory.Agent = agent
			if input.Project == "" && !input.ComposeOnly {
				result := checkAllDockerUpdates(ctx, inventory, snapshot, resolver, preflight)
				count, partial := 0, false
				for _, check := range result.Checks {
					switch check.Status {
					case "available":
						count++
					case "current":
					default:
						partial = true
					}
				}
				now := time.Now().UTC()
				_ = d.updateFleet(host, func(saved *fleetEvidence) {
					saved.Images, saved.ImagesAt, saved.ImagesPartial = &count, &now, partial
				})
				return result, nil
			}
			scoped := inventory
			scoped.Images = nil
			for _, row := range inventory.Images {
				if row.Container.ComposeProject != "" &&
					(input.ComposeOnly || row.Container.ComposeProject == input.Project) {
					scoped.Images = append(scoped.Images, row)
				}
			}
			if input.Project != "" && len(scoped.Images) == 0 {
				return nil, errComposeStackMembership
			}
			result := checkAllDockerUpdates(ctx, scoped, snapshot, resolver, preflight)
			result.dockerUpdateInventory = inventory
			return result, nil
		}
		if action == "docker-check-update" {
			snapshot, err := observer.InspectDocker(ctx, host.Destination, host.Bastion)
			if err != nil {
				return nil, err
			}
			for _, container := range snapshot.Containers {
				if container.ID == input.Container {
					check, err := app.CheckObservedDockerUpdate(ctx, host.ID, snapshot, container, time.Now().UTC(), resolver)
					if err != nil {
						return nil, err
					}
					result, err := newDockerUpdateCheck(input.Target, check)
					if err == nil {
						result.inspectReadiness(ctx, snapshot, container, preflight)
					}
					return result, err
				}
			}
			return nil, app.ErrDockerContainer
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
	return d.dockerRows(target, snapshot)
}

func (d *dashboard) dockerRows(target app.PlanTarget, snapshot discovery.DockerSnapshot) (dockerUpdateInventory, error) {
	registered, err := d.app.ComposeProjects()
	if err != nil {
		return dockerUpdateInventory{}, err
	}
	projects := make(map[string]app.ComposeProject)
	for _, project := range registered.Projects {
		if project.HostID == target.HostID {
			projects[project.Name] = project
		}
	}
	rows := make([]dockerUpdateRow, 0, len(snapshot.Containers))
	for _, container := range snapshot.Containers {
		suggested, _ := app.DockerTrackingReference(container.ImageReference, container.TrackingImage)
		row := dockerUpdateRow{Container: container, Suggested: suggested}
		if container.ComposeProject != "" && discovery.ValidComposeDirectory(container.ComposeDirectory) {
			row.ComposeDirectory = container.ComposeDirectory
			files := strings.Split(container.ComposeFiles, ",")
			if discovery.ValidComposePaths(row.ComposeDirectory, files) {
				row.ComposeFiles = files
			}
		}
		if project, ok := projects[container.ComposeProject]; ok {
			row.ComposeReady = true
			if composeLocationChanged(project, container) {
				row.PreviousComposePath = project.Directory
			}
		}
		rows = append(rows, row)
	}
	return dockerUpdateInventory{Target: target, Images: rows}, nil
}

func newDockerUpdateCheck(target app.PlanTarget, check app.DockerUpdateCheck) (dockerUpdateCheck, error) {
	result := dockerUpdateCheck{Target: target, DockerUpdateCheck: check, Tracked: true, Status: dockerScanStatus(check)}
	if check.Comparison != nil {
		ref, err := registry.ParseReference(check.Comparison.RegistryReference)
		if err != nil {
			return dockerUpdateCheck{}, err
		}
		result.DigestImage = ref.Registry + "/" + ref.Repository + "@" + check.Comparison.Registry.ManifestDigest
	}
	return result, nil
}

func composeLocationChanged(project app.ComposeProject, container discovery.DockerContainer) bool {
	if container.ComposeDirectory == "" {
		return false
	}
	if container.ComposeDirectory != project.Directory {
		return true
	}
	if container.ComposeFiles == "" {
		return false
	}
	return !project.MatchesContainerFiles(container)
}

func (check *dockerUpdateCheck) inspectReadiness(ctx context.Context, snapshot discovery.DockerSnapshot, container discovery.DockerContainer, preflight dockerPreflight) {
	if check.Status != "available" || preflight == nil {
		return
	}
	checkCtx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	result := preflight(checkCtx, snapshot, container)
	if errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
		result = imageReadiness{State: "blocked", Detail: "The update requirements check timed out. Check this container again."}
	}
	check.Readiness = &result
}

func checkAllDockerUpdates(ctx context.Context, inventory dockerUpdateInventory, snapshot discovery.DockerSnapshot, resolver registry.Resolver, preflight dockerPreflight) dockerUpdateScan {
	const workers = 4
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	at := time.Now().UTC()
	rows := inventory.Images
	results := make([]dockerScanEntry, len(rows))
	jobs := make(chan int, len(rows))
	for i := range rows {
		jobs <- i
	}
	close(jobs)
	var group sync.WaitGroup
	for range min(workers, len(rows)) {
		group.Go(func() {
			for i := range jobs {
				row := rows[i]
				if row.Suggested == "" {
					status := "untracked"
					if registry.ValidDigest(row.Container.ImageReference) {
						status = "local"
					}
					results[i] = dockerScanEntry{Status: status}
					continue
				}
				if ctx.Err() != nil {
					results[i] = dockerScanEntry{Status: "timed_out"}
					continue
				}
				checkCtx, stop := context.WithTimeout(ctx, 35*time.Second)
				check, err := app.CheckObservedDockerUpdate(checkCtx, inventory.Target.HostID, snapshot, row.Container, at, resolver)
				timedOut := errors.Is(checkCtx.Err(), context.DeadlineExceeded)
				stop()
				if timedOut {
					results[i] = dockerScanEntry{Status: "timed_out"}
				} else if err != nil {
					results[i] = dockerScanEntry{Status: "failed", Error: updateError(err), Issuer: errors.Is(err, registry.ErrTokenOrigin)}
				} else if result, err := newDockerUpdateCheck(inventory.Target, check); err != nil {
					results[i] = dockerScanEntry{Status: "failed", Error: updateError(err)}
				} else {
					result.inspectReadiness(ctx, snapshot, row.Container, preflight)
					results[i] = dockerScanEntry{Status: result.Status, Check: &result}
				}
			}
		})
	}
	group.Wait()
	scan := dockerUpdateScan{dockerUpdateInventory: inventory, Checks: make(map[string]dockerScanEntry, len(rows))}
	for i, row := range rows {
		scan.Checks[row.Container.ID] = results[i]
	}
	return scan
}

func dockerScanStatus(check app.DockerUpdateCheck) string {
	if check.Tags != nil && check.Tags.PinnedImage != "" {
		return "available"
	}
	compared := check.Comparison
	if compared == nil {
		return "unverified"
	}
	if compared.ManifestComparison == "different" && compared.ConfigComparison == "different" {
		return "available"
	}
	if compared.ConfigComparison != "match" {
		return "unverified"
	}
	if check.TagSearch == "limited" || check.TagSearch == "unavailable" {
		return "partial"
	}
	if ref, err := registry.ParseReference(compared.RegistryReference); err == nil && registry.ValidDigest(ref.Selector) {
		return "pinned"
	}
	return "current"
}
