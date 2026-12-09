package app

import (
	"context"
	"errors"

	"github.com/mfuryto/serverupdateops/internal/registry"
)

type DockerTagResult struct {
	CurrentImage string            `json:"current_image"`
	ContainerID  string            `json:"container_id"`
	CandidateTag string            `json:"candidate_tag,omitempty"`
	PinnedImage  string            `json:"pinned_image,omitempty"`
	Candidate    registry.Resolved `json:"candidate"`
	Limited      bool              `json:"limited"`
}

// DockerTrackingReference prefers the original version tag of a managed
// replacement. The Docker label is accepted only within its image repository.
func DockerTrackingReference(image, tracking string) (string, error) {
	configured, err := registry.DockerReference(image)
	if err != nil {
		return "", err
	}
	if tracking != "" {
		pinned, _ := registry.ParseReference(configured)
		ref, err := registry.ParseReference(tracking)
		if err == nil && sameRepository(ref, pinned) {
			return tracking, nil
		}
	}
	return configured, nil
}

func FindDockerTags(ctx context.Context, host Host, container, confirmed string, transport DockerInspector, resolver registry.Resolver, lister registry.TagLister) (DockerTagResult, error) {
	snapshot, err := transport.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return DockerTagResult{}, err
	}
	observed, err := findContainer(snapshot, container)
	if err != nil || observed.ID != container {
		return DockerTagResult{}, ErrDockerContainer
	}
	current, err := DockerTrackingReference(observed.ImageReference, observed.TrackingImage)
	if err != nil || current != confirmed {
		return DockerTagResult{}, ErrDockerUpdateDrift
	}
	ref, err := registry.ParseReference(confirmed)
	if err != nil {
		return DockerTagResult{}, err
	}
	if _, err := registry.LatestCompatibleTags(ref.Selector, nil); err != nil {
		return DockerTagResult{}, err
	}
	var platform registry.Platform
	for _, image := range snapshot.Images {
		if image.ID == observed.ImageID && image.MetadataStatus == "observed" {
			platform = registry.Platform{OS: image.OS, Architecture: image.Architecture, Variant: image.Variant}
		}
	}
	if platform.OS != "linux" || platform.Architecture == "" {
		return DockerTagResult{}, ErrDockerPlatform
	}
	tags, err := lister.ListTags(ctx, ref)
	if err != nil {
		return DockerTagResult{}, err
	}
	updates, err := registry.LatestCompatibleTags(ref.Selector, tags.Names)
	if err != nil {
		return DockerTagResult{}, err
	}
	const maxPlatforms = 5
	result := DockerTagResult{CurrentImage: current, ContainerID: container, Limited: tags.Limited || len(updates) > maxPlatforms}
	for _, tag := range updates[:min(maxPlatforms, len(updates))] {
		ref.Selector = tag
		candidate, err := resolver.Resolve(ctx, ref, platform)
		if errors.Is(err, registry.ErrPlatform) || errors.Is(err, registry.ErrNotFound) {
			continue
		}
		if err != nil {
			return DockerTagResult{}, err
		}
		if candidate.ConfigDigest == observed.ImageID {
			continue
		}
		if !registry.ValidDigest(candidate.ManifestDigest) || !registry.ValidDigest(candidate.ConfigDigest) ||
			candidate.Platform.OS != platform.OS || candidate.Platform.Architecture != platform.Architecture {
			return DockerTagResult{}, registry.ErrIntegrity
		}
		result.CandidateTag, result.Candidate = ref.String(), candidate
		ref.Selector = candidate.ManifestDigest
		result.PinnedImage = ref.String()
		break
	}
	return result, nil
}
