package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

// MatchesPinnedDockerImage accepts a verified platform manifest on containerd
// or a configuration digest on engines that only expose the legacy image ID.
func MatchesPinnedDockerImage(image, config, observedID, manifest string) bool {
	if manifest == "" {
		return observedID == config
	}
	ref, err := registry.ParseReference(image)
	return err == nil && registry.ValidDigest(ref.Selector) && manifest == ref.Selector
}

const dockerContainerFields = `{{.Image}} "name":{{json .Name}},"image_reference":{{json .Config.Image}},"image_id":{{json .Image}},"state":{{json .State.Status}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}""{{end}},"restart_policy":{{json .HostConfig.RestartPolicy.Name}},"compose_project":{{json (index .Config.Labels "com.docker.compose.project")}},"compose_service":{{json (index .Config.Labels "com.docker.compose.service")}},"compose_directory":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},"compose_files":{{json (index .Config.Labels "com.docker.compose.project.config_files")}},"compose_registration":{{json (index .Config.Labels "io.serverupdateops.compose.registration")}},"tracking_image":{{json (index .Config.Labels "io.serverupdateops.docker.tracking")}}`
const dockerRuntimeFormat = `{"client_version":{{json .Client.Version}},"engine_version":{{json .Server.Version}},"api_version":{{json .Server.APIVersion}},"os":{{json .Server.Os}},"architecture":{{json .Server.Arch}}}`
const dockerImageFormat = `"os":{{json .Os}},"architecture":{{json .Architecture}},"variant":{{json .Variant}},"repo_digests":{{json .RepoDigests}}}`
const dockerContainerFormat = dockerContainerFields + "}"
const dockerContainerManifestFormat = dockerContainerFields + `,"manifest_digest":{{with .ImageManifestDescriptor}}{{json .Digest}}{{else}}""{{end}}}`
const dockerInventoryLimit = 128
const dockerInventoryBytes = 128 << 10

// These commands address the daemon on the SSH host only. The templates
// select fields without transmitting entire inspect documents.
const dockerCommand = `PATH=/usr/bin:/bin:/usr/local/bin
export PATH LC_ALL=C
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_CUSTOM_HEADERS
[ "$(id -u)" -gt 0 ] || exit 1
set -e
printf 'serverupdateops-docker-v1\n'
if ! command -v docker >/dev/null 2>&1; then printf 'no_client\n'; exit 0; fi
docker_local() { docker --config /proc/self/fd --host unix:///var/run/docker.sock "$@"; }
if ! runtime=$(docker_local version --format '` + dockerRuntimeFormat + `' 2>&1); then
  case "$runtime" in *'permission denied'*) printf 'permission_denied\n';; *) printf 'daemon_unavailable\n';; esac
  exit 0
fi
ids=$(docker_local container ls --all --quiet --no-trunc)
set -f
set -- $ids
if [ "$#" -gt 128 ]; then printf 'inventory_limit\n'; exit 0; fi
printf 'runtime\t%s\n' "$runtime"
images=
for id do
  case "$id" in ''|*[!a-f0-9]*) exit 1;; esac
  [ "${#id}" -eq 64 ] || exit 1
  if ! row=$(docker_local container inspect --format '` + dockerContainerManifestFormat + `' -- "$id" 2>/dev/null) &&
     ! row=$(docker_local container inspect --format '` + dockerContainerFormat + `' -- "$id"); then
    printf 'inventory_incomplete\n'; exit 0
  fi
  image=${row%% *}
  digest=${image#sha256:}
  [ "$image" != "$digest" ] && [ "${#digest}" -eq 64 ] || exit 1
  case "$digest" in *[!a-f0-9]*) exit 1;; esac
  printf 'container\t{"id":"%s",%s\n' "$id" "${row#* }"
  case " $images " in
    *" $image "*) ;;
    *)
      images="$images $image"
      if info=$(docker_local image inspect --format '` + dockerImageFormat + `' -- "$image"); then
        printf 'image\t{"id":"%s",%s\n' "$image" "$info"
      else
        printf 'missing_image\t%s\n' "$image"
      fi
      ;;
  esac
done
if [ "$(docker_local container ls --all --quiet --no-trunc)" != "$ids" ]; then
  printf 'inventory_incomplete\n'; exit 0
fi
printf 'end\n'`

var (
	ErrDockerClient = errors.New("Docker CLI unavailable on the host")
	ErrDockerSocket = errors.New("access to the local Docker socket was denied")
	ErrDockerDaemon = errors.New("local Docker daemon unavailable")
	ErrDockerLimit  = errors.New("Docker inventory exceeds 128 containers")
	ErrDockerStale  = errors.New("Docker inventory changed during collection; retry the snapshot")
	ErrDockerData   = errors.New("invalid or incomplete Docker inventory evidence")

	containerID   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	dockerDigest  = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	dockerToken   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	dockerVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,127}$`)
	imageName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,254}$`)
)

type DockerSnapshot struct {
	Runtime    DockerRuntime     `json:"runtime"`
	Containers []DockerContainer `json:"containers"`
	Images     []DockerImage     `json:"images"`
}

type DockerRuntime struct {
	ClientVersion string `json:"client_version"`
	EngineVersion string `json:"engine_version"`
	APIVersion    string `json:"api_version"`
	OS            string `json:"os"`
	Architecture  string `json:"architecture"`
}

type DockerContainer struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	ImageReference      string `json:"image_reference"`
	ImageID             string `json:"image_id"`
	ManifestDigest      string `json:"manifest_digest,omitempty"`
	State               string `json:"state"`
	Health              string `json:"health,omitempty"`
	RestartPolicy       string `json:"restart_policy,omitempty"`
	ComposeProject      string `json:"compose_project,omitempty"`
	ComposeService      string `json:"compose_service,omitempty"`
	ComposeDirectory    string `json:"-"`
	ComposeFiles        string `json:"-"`
	ComposeRegistration string `json:"compose_registration,omitempty"`
	TrackingImage       string `json:"tracking_image,omitempty"`
}

type DockerImage struct {
	ID             string   `json:"id"`
	OS             string   `json:"os,omitempty"`
	Architecture   string   `json:"architecture,omitempty"`
	Variant        string   `json:"variant,omitempty"`
	RepoDigests    []string `json:"repo_digests"`
	MetadataStatus string   `json:"metadata_status"`
}

func (s SSH) InspectDocker(ctx context.Context, destination, bastion string) (DockerSnapshot, error) {
	output, err := s.runBounded(ctx, destination, bastion, dockerCommand, "", dockerInventoryBytes)
	if err != nil {
		return DockerSnapshot{}, err
	}
	return parseDocker(output)
}

func parseDocker(output string) (DockerSnapshot, error) {
	body, ok := strings.CutPrefix(output, "serverupdateops-docker-v1\n")
	if !ok || len(output) > dockerInventoryBytes {
		return DockerSnapshot{}, ErrDockerData
	}
	switch body {
	case "no_client\n":
		return DockerSnapshot{}, ErrDockerClient
	case "permission_denied\n":
		return DockerSnapshot{}, ErrDockerSocket
	case "daemon_unavailable\n":
		return DockerSnapshot{}, ErrDockerDaemon
	case "inventory_limit\n":
		return DockerSnapshot{}, ErrDockerLimit
	}
	if strings.HasSuffix(body, "inventory_incomplete\n") {
		return DockerSnapshot{}, ErrDockerStale
	}
	payload, ok := strings.CutSuffix(body, "\nend\n")
	if !ok {
		return DockerSnapshot{}, ErrDockerData
	}
	runtime, records, _ := strings.Cut(payload, "\n")
	value, ok := strings.CutPrefix(runtime, "runtime\t")
	snapshot := DockerSnapshot{Containers: []DockerContainer{}, Images: []DockerImage{}}
	if !ok || !decodeDockerRecord(value, &snapshot.Runtime) || !validDockerRuntime(snapshot.Runtime) {
		return DockerSnapshot{}, ErrDockerData
	}
	containers, images := map[string]bool{}, map[string]bool{}
	for line := range strings.SplitSeq(records, "\n") {
		if records == "" {
			break
		}
		kind, value, _ := strings.Cut(line, "\t")
		switch kind {
		case "container":
			var record struct {
				DockerContainer
				Directory string `json:"compose_directory"`
				Files     string `json:"compose_files"`
			}
			if !decodeDockerRecord(value, &record) || !validDockerContainer(record.DockerContainer) ||
				containers[record.ID] || len(snapshot.Containers) == dockerInventoryLimit {
				return DockerSnapshot{}, ErrDockerData
			}
			container := record.DockerContainer
			container.ComposeDirectory = record.Directory
			container.ComposeFiles = normalizeComposeFileLabels(record.Directory, record.Files)
			containers[container.ID] = true
			container.Name = strings.TrimPrefix(container.Name, "/")
			snapshot.Containers = append(snapshot.Containers, container)
		case "image", "missing_image":
			image := DockerImage{ID: value, MetadataStatus: "unavailable", RepoDigests: []string{}}
			if kind == "image" {
				image = DockerImage{}
				if !decodeDockerRecord(value, &image) || !validDockerImage(image) {
					return DockerSnapshot{}, ErrDockerData
				}
				image.MetadataStatus = "observed"
				if image.RepoDigests == nil {
					image.RepoDigests = []string{}
				}
				slices.Sort(image.RepoDigests)
			}
			if !dockerDigest.MatchString(image.ID) || images[image.ID] || len(images) == dockerInventoryLimit {
				return DockerSnapshot{}, ErrDockerData
			}
			images[image.ID] = true
			snapshot.Images = append(snapshot.Images, image)
		default:
			return DockerSnapshot{}, ErrDockerData
		}
	}
	used := make(map[string]bool, len(images))
	for _, container := range snapshot.Containers {
		if !images[container.ImageID] {
			return DockerSnapshot{}, ErrDockerData
		}
		used[container.ImageID] = true
	}
	if len(used) != len(images) {
		return DockerSnapshot{}, ErrDockerData
	}
	slices.SortFunc(snapshot.Containers, func(a, b DockerContainer) int { return strings.Compare(a.ID, b.ID) })
	slices.SortFunc(snapshot.Images, func(a, b DockerImage) int { return strings.Compare(a.ID, b.ID) })
	return snapshot, nil
}

func decodeDockerRecord(raw string, value any) bool {
	decoder := json.NewDecoder(bytes.NewBufferString(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func validDockerRuntime(runtime DockerRuntime) bool {
	return dockerVersion.MatchString(runtime.ClientVersion) && dockerVersion.MatchString(runtime.EngineVersion) &&
		dockerVersion.MatchString(runtime.APIVersion) && dockerToken.MatchString(runtime.OS) &&
		dockerToken.MatchString(runtime.Architecture)
}

// DockerHealthcheckAbsent identifies inventory and runtime records without a configured check.
func DockerHealthcheckAbsent(health string) bool {
	return health == "" || health == "none"
}

func DockerReadyForUpdate(state, health string) bool {
	return state == "running" && (health == "healthy" || DockerHealthcheckAbsent(health))
}

func validDockerContainer(container DockerContainer) bool {
	return containerID.MatchString(container.ID) && dockerToken.MatchString(strings.TrimPrefix(container.Name, "/")) &&
		validImageReference(container.ImageReference) && dockerDigest.MatchString(container.ImageID) &&
		(container.ManifestDigest == "" || dockerDigest.MatchString(container.ManifestDigest)) &&
		slices.Contains([]string{"created", "running", "paused", "restarting", "removing", "exited", "dead"}, container.State) &&
		slices.Contains([]string{"", "none", "starting", "healthy", "unhealthy", "uninitialized"}, container.Health) &&
		slices.Contains([]string{"", "no", "always", "on-failure", "unless-stopped"}, container.RestartPolicy) &&
		(container.ComposeProject == "" || dockerToken.MatchString(container.ComposeProject)) &&
		(container.ComposeService == "" || dockerToken.MatchString(container.ComposeService)) &&
		(container.ComposeRegistration == "" || containerID.MatchString(container.ComposeRegistration)) &&
		(container.TrackingImage == "" || validImageReference(container.TrackingImage))
}

func validDockerImage(image DockerImage) bool {
	if image.MetadataStatus != "" || !dockerToken.MatchString(image.OS) || !dockerToken.MatchString(image.Architecture) ||
		(image.Variant != "" && !dockerToken.MatchString(image.Variant)) {
		return false
	}
	for _, ref := range image.RepoDigests {
		if !strings.Contains(ref, "@") || !validImageReference(ref) {
			return false
		}
	}
	return true
}

func validImageReference(value string) bool {
	name, digest, pinned := strings.Cut(value, "@")
	return imageName.MatchString(name) && !strings.Contains(name, "://") &&
		(!pinned || dockerDigest.MatchString(digest))
}

func (s SSH) InspectDockerPinned(ctx context.Context, destination, bastion, key string) (DockerSnapshot, error) {
	if rolloutwire.ValidateHostKey(key) != nil {
		return DockerSnapshot{}, ErrDockerUpdate
	}
	s.hostKey = key
	return s.InspectDocker(ctx, destination, bastion)
}
