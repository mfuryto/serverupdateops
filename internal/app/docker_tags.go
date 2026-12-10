package app

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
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

type DockerUpdateCheck struct {
	Tags       *DockerTagResult `json:"tags,omitempty"`
	Comparison *ImageComparison `json:"comparison,omitempty"`
	TagSearch  string           `json:"tag_search,omitempty"`
}

// CheckDockerUpdate uses the image tracked by the observed container. It tries
// newer compatible tags first when meaningful, then checks the tracked image.
func CheckDockerUpdate(ctx context.Context, host Host, container string, transport DockerInspector, resolver registry.Resolver) (DockerUpdateCheck, error) {
	snapshot, err := transport.InspectDocker(ctx, host.Destination, host.Bastion)
	if err != nil {
		return DockerUpdateCheck{}, err
	}
	at := time.Now().UTC()
	observed, err := findContainer(snapshot, container)
	if err != nil || observed.ID != container {
		return DockerUpdateCheck{}, ErrDockerContainer
	}
	return CheckObservedDockerUpdate(ctx, host.ID, snapshot, observed, at, resolver)
}

// CheckObservedDockerUpdate compares a container from an already collected snapshot.
func CheckObservedDockerUpdate(ctx context.Context, hostID string, snapshot discovery.DockerSnapshot, observed discovery.DockerContainer, at time.Time, resolver registry.Resolver) (DockerUpdateCheck, error) {
	current, err := DockerTrackingReference(observed.ImageReference, observed.TrackingImage)
	if err != nil {
		return DockerUpdateCheck{}, err
	}
	ref, err := registry.ParseReference(current)
	if err != nil {
		return DockerUpdateCheck{}, err
	}
	var result DockerUpdateCheck
	if _, err := registry.LatestCompatibleTags(ref.Selector, nil); err == nil {
		if lister, ok := resolver.(registry.TagLister); ok {
			tags, err := findDockerTags(ctx, current, ref, snapshot, observed, resolver, lister)
			switch {
			case err == nil && tags.PinnedImage != "":
				result.Tags = &tags
				return result, nil
			case err == nil && tags.Limited:
				result.TagSearch = "limited"
			case err == nil:
				result.TagSearch = "checked"
			case errors.Is(err, registry.ErrAuth), errors.Is(err, registry.ErrNotFound), errors.Is(err, registry.ErrRegistry):
				result.TagSearch = "unavailable"
			default:
				return result, err
			}
		}
	}
	compared, err := compareContainer(ctx, hostID, current, ref, snapshot, observed, at, resolver)
	if err != nil {
		return result, err
	}
	result.Comparison = &compared
	return result, nil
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
	if tag, _, pinned := strings.Cut(configured, "@"); pinned && strings.Contains(tag[strings.LastIndex(tag, "/")+1:], ":") {
		return tag, nil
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
	return findDockerTags(ctx, current, ref, snapshot, observed, resolver, lister)
}

func findDockerTags(ctx context.Context, current string, ref registry.Reference, snapshot discovery.DockerSnapshot, observed discovery.DockerContainer, resolver registry.Resolver, lister registry.TagLister) (DockerTagResult, error) {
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
	result := DockerTagResult{CurrentImage: current, ContainerID: observed.ID, Limited: tags.Limited || len(updates) > maxPlatforms}
	for _, tag := range updates[:min(maxPlatforms, len(updates))] {
		ref.Selector = tag
		candidate, err := resolver.Resolve(ctx, ref, platform)
		if errors.Is(err, registry.ErrPlatform) || errors.Is(err, registry.ErrNotFound) {
			continue
		}
		if err != nil {
			return DockerTagResult{}, err
		}
		if matchesObservedImage(observed, candidate) {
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
