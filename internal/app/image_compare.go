package app

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var (
	ErrDockerContainer = errors.New("Docker container was not found or did not uniquely match")
	ErrDockerPlatform  = errors.New("platform of the observed local image is unavailable")
)

type ImageComparison struct {
	SchemaVersion        int               `json:"schema_version"`
	HostID               string            `json:"host_id"`
	ObservedAt           time.Time         `json:"observed_at"`
	ComparedAt           time.Time         `json:"compared_at"`
	ContainerID          string            `json:"container_id"`
	ContainerState       string            `json:"container_state"`
	ComposeProject       string            `json:"compose_project,omitempty"`
	ComposeService       string            `json:"compose_service,omitempty"`
	RegistryReference    string            `json:"registry_reference"`
	ConfiguredImage      string            `json:"configured_image"`
	ObservedConfigDigest string            `json:"observed_config_digest"`
	ObservedManifest     string            `json:"observed_manifest_digest,omitempty"`
	Registry             registry.Resolved `json:"registry"`
	ManifestComparison   string            `json:"manifest_comparison"`
	ConfigComparison     string            `json:"config_comparison"`
}

type ComposeDockerInspector interface {
	ComposeInspector
	DockerInspector
}

func (a App) CompareComposeImage(ctx context.Context, id, project, container, image string, transport ComposeDockerInspector, resolver registry.Resolver) (ImageComparison, error) {
	ref, err := registry.ParseReference(image)
	if err != nil {
		return ImageComparison{}, err
	}
	observation, err := a.inspectComposeTarget(ctx, id, project, container, transport, nil)
	if err != nil {
		return ImageComparison{}, err
	}
	return compareContainer(ctx, id, image, ref, observation.snapshot, observation.container, observation.at, resolver)
}

type composeObservation struct {
	host      Host
	project   ComposeProject
	snapshot  discovery.DockerSnapshot
	container discovery.DockerContainer
	at        time.Time
}

func (a App) inspectComposeTarget(ctx context.Context, id, project, container string, transport ComposeDockerInspector, expected *ComposePlanEvidence) (composeObservation, error) {
	if !target.ValidLabel(id) || !projectName.MatchString(project) {
		return composeObservation{}, ErrComposeMissing
	}
	registered, err := a.ComposeProjects()
	if err != nil {
		return composeObservation{}, err
	}
	index, found := slices.BinarySearchFunc(registered.Projects, ComposeProject{HostID: id, Name: project}, compareProjects)
	if !found {
		return composeObservation{}, ErrComposeMissing
	}
	entry := registered.Projects[index]
	host, err := a.Host(id)
	if err != nil {
		return composeObservation{}, err
	}
	if expected != nil && (host.Destination != expected.Target.Destination || host.Bastion != expected.Target.Bastion || !reflect.DeepEqual(entry, expected.Project)) {
		return composeObservation{}, ErrComposePlanDrift
	}
	snapshot, err := transport.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return composeObservation{}, err
	}
	observedAt := time.Now().UTC()
	observed, err := findContainer(snapshot, container)
	if err != nil {
		return composeObservation{}, err
	}
	legacyFiles := observed.ComposeFiles == strings.Join(entry.fileNames(), ",")
	managedFiles := observed.ComposeRegistration != "" && observed.ComposeRegistration == composeRegistration(entry)
	if observed.ComposeProject != project || observed.ComposeService == "" ||
		observed.ComposeDirectory != entry.Directory || (!legacyFiles && !managedFiles) {
		return composeObservation{}, ErrComposeMember
	}
	current, err := transport.InspectComposeFiles(ctx, host.Destination, host.Bastion, entry.Directory, entry.fileNames())
	if err != nil {
		return composeObservation{}, err
	}
	if !reflect.DeepEqual(current, entry.ComposeFiles) {
		return composeObservation{}, ErrComposeDrift
	}
	return composeObservation{host, entry, snapshot, observed, observedAt}, nil
}

func (a App) CompareDockerImage(ctx context.Context, id, container, image string, transport DockerInspector, resolver registry.Resolver) (ImageComparison, error) {
	ref, err := registry.ParseReference(image)
	if err != nil {
		return ImageComparison{}, err
	}
	host, err := a.Host(id)
	if err != nil {
		return ImageComparison{}, err
	}
	return CompareDockerImageAt(ctx, host, container, image, ref, transport, resolver)
}

func CompareDockerImageAt(ctx context.Context, host Host, container, image string, ref registry.Reference, transport DockerInspector, resolver registry.Resolver) (ImageComparison, error) {
	snapshot, err := transport.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return ImageComparison{}, err
	}
	observedAt := time.Now().UTC()
	observed, err := findContainer(snapshot, container)
	if err != nil {
		return ImageComparison{}, err
	}
	return compareContainer(ctx, host.ID, image, ref, snapshot, observed, observedAt, resolver)
}

func findContainer(snapshot discovery.DockerSnapshot, selector string) (discovery.DockerContainer, error) {
	var result discovery.DockerContainer
	for _, container := range snapshot.Containers {
		if selector == container.ID || selector == container.Name {
			if result.ID != "" {
				return discovery.DockerContainer{}, ErrDockerContainer
			}
			result = container
		}
	}
	if result.ID == "" {
		return discovery.DockerContainer{}, ErrDockerContainer
	}
	return result, nil
}

func compareContainer(ctx context.Context, host, image string, ref registry.Reference, snapshot discovery.DockerSnapshot, container discovery.DockerContainer, observedAt time.Time, resolver registry.Resolver) (ImageComparison, error) {
	var observed discovery.DockerImage
	for _, image := range snapshot.Images {
		if image.ID == container.ImageID {
			observed = image
			break
		}
	}
	if observed.MetadataStatus != "observed" || observed.OS == "" || observed.Architecture == "" {
		return ImageComparison{}, ErrDockerPlatform
	}
	platform := registry.Platform{OS: observed.OS, Architecture: observed.Architecture, Variant: observed.Variant}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resolved, err := resolver.Resolve(ctx, ref, platform)
	if err != nil {
		return ImageComparison{}, err
	}
	result := ImageComparison{
		SchemaVersion: SchemaVersion, HostID: host, ObservedAt: observedAt, ContainerID: container.ID,
		ContainerState: container.State, ComposeProject: container.ComposeProject, ComposeService: container.ComposeService,
		RegistryReference: image, ConfiguredImage: container.ImageReference, ObservedConfigDigest: container.ImageID,
		Registry: resolved, ManifestComparison: "unknown", ConfigComparison: "different",
	}
	if matchesObservedImage(container, resolved) {
		result.ConfigComparison = "match"
		result.ObservedConfigDigest = resolved.ConfigDigest
	}
	cached, config := observedManifest(ctx, ref, platform, container, observed, resolved, resolver)
	if cached != "" {
		result.ObservedManifest = cached
		result.ObservedConfigDigest = config
		if config == resolved.ConfigDigest {
			result.ConfigComparison = "match"
		}
		result.ManifestComparison = "different"
		if cached == resolved.ManifestDigest {
			result.ManifestComparison = "match"
		}
	}
	result.ComparedAt = time.Now().UTC()
	return result, nil
}

func matchesObservedImage(container discovery.DockerContainer, resolved registry.Resolved) bool {
	if container.ManifestDigest != "" {
		return container.ManifestDigest == resolved.ManifestDigest
	}
	return container.ImageID == resolved.ConfigDigest
}

func observedManifest(ctx context.Context, ref registry.Reference, platform registry.Platform, container discovery.DockerContainer, image discovery.DockerImage, candidate registry.Resolved, resolver registry.Resolver) (string, string) {
	seen := map[string]bool{}
	var observed, config string
	for _, value := range append(append([]string{}, image.RepoDigests...), container.ImageReference) {
		pinned, err := registry.ParseReference(value)
		if err != nil || pinned.Registry != ref.Registry || pinned.Repository != ref.Repository {
			normalized, normalizeErr := registry.DockerReference(value)
			requested, requestErr := registry.DockerReference(ref.Registry + "/" + ref.Repository)
			if normalizeErr != nil || requestErr != nil {
				continue
			}
			pinned, err = registry.ParseReference(normalized)
			normalizedRef, _ := registry.ParseReference(requested)
			if err != nil || pinned.Registry != normalizedRef.Registry || pinned.Repository != normalizedRef.Repository {
				continue
			}
			// Use only the authority and repository the operator approved.
			pinned.Registry, pinned.Repository = ref.Registry, ref.Repository
		}
		if !registry.ValidDigest(pinned.Selector) || seen[pinned.Selector] {
			continue
		}
		seen[pinned.Selector] = true
		if len(seen) > 4 {
			return "", ""
		}
		match := candidate
		if pinned.Selector != candidate.ReferenceDigest && pinned.Selector != candidate.ManifestDigest {
			match, err = resolver.Resolve(ctx, pinned, platform)
		}
		if err != nil {
			if container.ManifestDigest == "" {
				return "", ""
			}
			continue
		}
		if !matchesObservedImage(container, match) {
			continue
		}
		if observed != "" && observed != match.ManifestDigest {
			return "", ""
		}
		observed, config = match.ManifestDigest, match.ConfigDigest
	}
	return observed, config
}
