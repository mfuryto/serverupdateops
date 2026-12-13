package discovery

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/registry"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var ErrDockerUpdate = errors.New("standalone Docker update requirements failed or the outcome needs reconciliation")

// DockerUpdateDiagnostic carries a fixed check result, without command output
// or details from container settings.
type DockerUpdateDiagnostic struct{ message string }

func (e DockerUpdateDiagnostic) Error() string { return e.message }

func dockerUpdateDiagnostic(output string) error {
	code, ok := strings.CutPrefix(strings.TrimSuffix(output, "\n"), "serverupdateops-docker-block-v1\t")
	if !ok {
		return nil
	}
	message := map[string]string{
		"setup":          "Docker update prerequisites could not be checked. Verify Docker, jq, curl, flock and the host agent on the target.",
		"lock":           "The Docker update lock could not be acquired. Check whether another update is active.",
		"inspect":        "The original container could not be inspected. Refresh the container list and try again.",
		"configuration":  "The container uses settings that cannot be preserved by this update workflow. Review its restart policy, ports, mounts and privileges.",
		"network":        "The container's Docker networks could not be verified. Check the network driver, IP configuration and network attachments.",
		"baseline":       "The original container state, image or configuration changed. Refresh and review the update again.",
		"writable-layer": "The container has changes in its writable layer. Review those files and move persistent data into a volume or bind mount before replacing the container.",
		"image":          "Docker could not pull or verify the approved image on the target. Check registry access and image availability on that server.",
		"replacement":    "The replacement could not be created with the approved image and matching settings.",
		"switch":         "The replacement failed during the switch or runtime verification.",
		"restore":        "The original container could not be confirmed after trying to restore it.",
		"observe":        "The running container could not be verified. Check its status and reconcile the operation.",
	}[code]
	if message == "" {
		return nil
	}
	return DockerUpdateDiagnostic{message}
}

// Inspect and create payloads stay on the SSH target. The web client receives
// only identity, a fingerprint and health evidence, never the container env.
const dockerUpdateCommand = `PATH=/usr/bin:/bin:/usr/local/bin
export PATH LC_ALL=C
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_CUSTOM_HEADERS
set -euf
umask 077
stage=setup
trap 'result=$?; if [ "$result" -ne 0 ]; then printf "serverupdateops-docker-block-v1\t%s\n" "$stage"; exit 0; fi' EXIT
uid=$(id -u)
[ "$uid" -gt 0 ]
for field in operation name old_id old_config fingerprint plan expires image config tracking network_digest; do
  IFS= read -r "$field"
done
docker_local() { docker --config /proc/self/fd --host unix:///var/run/docker.sock "$@"; }
inspect() { docker_local container inspect --format '{{json .}}' -- "$1"; }
stage=lock
lockdir=/tmp/serverupdateops-docker-$uid
mkdir -m 700 -- "$lockdir" 2>/dev/null || :
[ ! -L "$lockdir" ] && [ "$(stat -c '%u:%a:%F' -- "$lockdir")" = "$uid:700:directory" ]
lock="$lockdir/$name.lock"
[ ! -L "$lock" ]
exec 9>>"$lock"
flock -w 5 9
previous="suo-previous-$plan"
candidate="suo-candidate-$plan"
canonical() {
  jq -ceS '{
    config:(.Config|del(.Image,.Labels["io.serverupdateops.docker.plan"],.Labels["io.serverupdateops.docker.tracking"]) |
      .Labels = (.Labels // {})),
    host:(.HostConfig | if .OomKillDisable == null then .OomKillDisable = false else . end),
    mounts:((.Mounts // []) | sort_by(.Destination))
  }'
}
supported() {
  printf '%s\n' "$1" | jq -e '
    .HostConfig as $h |
    ((.Config.Labels // {}) | keys | all(test("^(com\\.docker\\.(compose|swarm)\\.|io\\.kubernetes\\.)") | not)) and
    ((.Config.MacAddress // "") == "") and
    ($h.Privileged == false) and ($h.AutoRemove == false) and
    ($h.PidMode == "" or $h.PidMode == "private") and
    ($h.IpcMode == "" or $h.IpcMode == "private" or $h.IpcMode == "shareable") and
    ($h.UTSMode == "" or $h.UTSMode == "private") and ($h.UsernsMode == "") and
    (($h.CgroupnsMode // "") == "" or $h.CgroupnsMode == "private") and
    (($h.Tmpfs // {}) | length == 0) and
    (($h.CapAdd // []) | length == 0) and (($h.Devices // []) | length == 0) and
    (($h.DeviceRequests // []) | length == 0) and (($h.DeviceCgroupRules // []) | length == 0) and
    (($h.SecurityOpt // []) | length == 0) and (($h.VolumesFrom // []) | length == 0) and
    (($h.Links // []) | length == 0) and (($h.ContainerIDFile // "") == "") and
    ($h.PublishAllPorts == false) and
    (($h.PortBindings // {}) | [.[][]] | all(.HostPort != "" and .HostPort != "0")) and
    ($h.RestartPolicy.Name == "no" or $h.RestartPolicy.Name == "" or $h.RestartPolicy.Name == "unless-stopped") and
    ((.Mounts // []) | all(.Type == "bind" or .Type == "volume"))
  ' >/dev/null
}
# Bind endpoint settings to Docker network identities, excluding dynamically
# allocated addresses, endpoint IDs and engine-generated DNS names.
stage=setup
api_version=$(docker_local version --format '{{.Server.APIVersion}}')
api_minor=$(printf '%s\n' "$api_version" | jq -eR '
  capture("^1[.](?<minor>[0-9]{1,3})$").minor | tonumber
')
network_snapshot() {
  model=$(printf '%s\n' "$1" | jq -ceS --argjson api "$api_minor" '
    .Id[0:12] as $short |
    (.NetworkSettings.Networks | to_entries) |
    select(length >= 1 and length <= 8 and (length == 1 or $api >= 44)) |
    select(all(
      (.key | test("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")) and
      ((.value.IPAMConfig // {}) | length == 0) and
      ((.value.Links // []) | length == 0) and
      ((.value.DriverOpts // {}) | length == 0) and
      ((.value.GwPriority // 0) | type == "number" and (floor == .) and (. == 0 or $api >= 48)) and
      ((.value.Aliases // []) | length <= 32 and all(test("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")))
    )) |
    map({name:.key, observed_id:(.value.NetworkID // ""),
         aliases:((.value.Aliases // []) | map(select($api >= 45 or . != $short)) | unique),
         priority:(.value.GwPriority // 0)}) |
    sort_by(.name)
  ') || return 1
  topology=$(printf '%s\n' "$model" | jq -cr '.[]' |
    while IFS= read -r endpoint; do
      network=$(printf '%s\n' "$endpoint" | jq -er .name) || exit 1
      observed_id=$(printf '%s\n' "$endpoint" | jq -er .observed_id) || exit 1
      if [ -z "$observed_id" ]; then
        [ "$2" = created ] || exit 1
        lookup="$network"
      else
        lookup="$observed_id"
      fi
      settings=$(docker_local network inspect --format '{{json .}}' -- "$lookup") || exit 1
      printf '%s\n' "$settings" | jq -ce --arg name "$network" --arg seen "$observed_id" --argjson endpoint "$endpoint" '
        select(.Name == $name and .Driver == "bridge" and .Scope == "local" and
               .Ingress != true and .ConfigOnly != true and
               (.Id | test("^[a-f0-9]{64}$")) and ($seen == "" or .Id == $seen)) |
        {endpoint:($endpoint | del(.observed_id)),
         network:{id:.Id, name:.Name, internal:.Internal, ipam:.IPAM,
                  enable_ipv4:.EnableIPv4, enable_ipv6:.EnableIPv6, options:.Options}}
      ' || exit 1
    done) || return 1
  mode=$(printf '%s\n' "$1" | jq -er .HostConfig.NetworkMode) || return 1
  topology=$(printf '%s\n' "$topology" | jq -cesS --arg mode "$mode" '
    select(any(.network.name == $mode or .network.id == $mode or
               ($mode == "default" and .network.name == "bridge")))
  ') || return 1
  network_names=$(printf '%s\n' "$topology" | jq -er '[.[].network.name] | join(",")') || return 1
  checksum=$(printf '%s\n' "$topology" | sha256sum) || return 1
  observed_network_digest=${checksum%% *}
  endpoints=$(printf '%s\n' "$topology" | jq -ceS '
    map({key:.network.name, value:({NetworkID:.network.id} +
          (if .endpoint.aliases == [] then {} else {Aliases:.endpoint.aliases} end) +
          (if .endpoint.priority == 0 then {} else {GwPriority:.endpoint.priority} end))}) | from_entries
  ') || return 1
}
check_network_digest() {
  if [ -n "$network_digest" ]; then
    [ "$observed_network_digest" = "$network_digest" ]
  else
    # Unversioned plans from before network fingerprints covered only bridge.
    [ "$network_names" = bridge ]
  fi
}
fingerprint_of() {
  canonical_json=$(printf '%s\n' "$1" | canonical) || return 1
  checksum=$(printf '%s\n' "$canonical_json" | sha256sum)
  printf '%s' "${checksum%% *}"
}
emit() {
  inspected=$(inspect "$name") || return 1
  value=$(fingerprint_of "$inspected") || return 1
  network_snapshot "$inspected" live || return 1
  retained=false
  if [ -n "$plan" ] && inspect "$old_id" 2>/dev/null | jq -e --arg name "/$previous" --arg cfg "$old_config" '
    .Name == $name and .Image == $cfg and .State.Status == "exited"
  ' >/dev/null; then
    retained=true
  fi
  payload=$(printf '%s\n' "$inspected" | jq -ce --arg checksum "$value" --arg outcome "$1" --argjson retained "$retained" \
    --arg networks "$network_names" --arg net_digest "$observed_network_digest" '
    {id:.Id, name:(.Name|ltrimstr("/")), config:.Image, image:.Config.Image, state:.State.Status,
     health:(.State.Health.Status // ""), plan:(.Config.Labels["io.serverupdateops.docker.plan"] // ""),
     fingerprint:$checksum, outcome:$outcome, retained:$retained,
     networks:$networks, network_digest:$net_digest} +
    (if .ImageManifestDescriptor.Digest then {manifest:.ImageManifestDescriptor.Digest} else {} end)
  ') || return 1
  printf 'serverupdateops-docker-update-v1\t%s\n' "$payload"
}
check_original() {
  stage=inspect
  source=$(inspect "$name") || return 1
  stage=configuration
  supported "$source" || return 1
  stage=network
  network_snapshot "$source" live || return 1
  if [ "$operation" = apply ]; then check_network_digest || return 1; fi
  stage=baseline
  printf '%s\n' "$source" | jq -e --arg old "$old_id" --arg cfg "$old_config" --arg name "/$name" '
    .Name == $name and .Id == $old and .Image == $cfg and .State.Status == "running" and
    ((.State.Health.Status // "") as $health | $health == "healthy" or $health == "" or $health == "none")
  ' >/dev/null || return 1
  changed=$(docker_local container diff "$old_id") || return 1
  stage=writable-layer
  [ -z "$changed" ] || return 1
  stage=baseline
  if [ "$fingerprint" != "" ]; then
    value=$(fingerprint_of "$source") || return 1
    [ "$value" = "$fingerprint" ] || return 1
  fi
}
runtime_sample() {
  docker_local container inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.State.StartedAt}} {{.RestartCount}}' -- "$1"
}
wait_ready() {
  previous_sample=
  for _ in $(seq 1 20); do
    state=$(runtime_sample "$1") || return 1
    case "$state" in
      'running healthy '*) return 0 ;;
      'running none '*)
        [ "$2" = true ] || return 1
        [ "$state" != "$previous_sample" ] || return 0 ;;
      'exited '*|'dead '*|'restarting '*|'running unhealthy '*) return 1 ;;
    esac
    previous_sample=$state
    sleep 3
  done
  return 1
}
if [ "$operation" = status ]; then
  stage=observe
  inspected=$(inspect "$name")
  absent=$(printf '%s\n' "$inspected" | jq '(.State.Health.Status // "") as $health | $health == "" or $health == "none"')
  if [ "$absent" = true ]; then
    runtime_id=$(printf '%s\n' "$inspected" | jq -er .Id)
    wait_ready "$runtime_id" true
    [ "$(inspect "$name" | jq -er .Id)" = "$runtime_id" ]
  fi
  emit observed
  exit
fi
check_original
allow_no_health=$(printf '%s\n' "$source" | jq '(.State.Health.Status // "") as $health | $health == "" or $health == "none"')
if [ "$operation" = plan ]; then
  emit eligible
  exit
fi
[ "$(date +%s)" -lt "$expires" ]
stage=image
image_progress() { printf 'serverupdateops-image-stage-v1 %s\n' "$1" >&2 || :; }
if ! candidate_metadata=$(docker_local image inspect --format '{{json .}}' -- "$image" 2>/dev/null); then
  image_progress pulling_image
  docker --host unix:///var/run/docker.sock image pull --quiet "$image" >/dev/null 2>&1
  candidate_metadata=$(docker_local image inspect --format '{{json .}}' -- "$image")
fi
printf '%s\n' "$candidate_metadata" | jq -e --arg config "$config" --arg manifest "${image##*@}" '
  if .Descriptor.Digest then .Descriptor.Digest == $manifest else .Id == $config end
' >/dev/null
check_original
stage=replacement
image_progress replacing_container
! inspect "$previous" >/dev/null 2>&1
! inspect "$candidate" >/dev/null 2>&1
# Create while the original is still active. Docker fills defaults from the
# new image, so verify the stored settings before stopping the old container.
new_id=$(printf '%s\n' "$source" |
  jq -ce --arg image "$image" --arg plan "$plan" --arg tracking "$tracking" --argjson endpoints "$endpoints" '
    .Config + {HostConfig:.HostConfig, NetworkingConfig:{EndpointsConfig:$endpoints}} |
    .Image = $image |
    .Labels["io.serverupdateops.docker.plan"] = $plan |
    .Labels["io.serverupdateops.docker.tracking"] = $tracking
  ' |
  curl -q -fsS --noproxy '*' --unix-socket /var/run/docker.sock --max-time 30     -H 'Content-Type: application/json' --data-binary @-     "http://localhost/containers/create?name=$candidate" |
  jq -er '.Id | select(type == "string" and test("^[0-9a-f]{64}$"))')
new=$(inspect "$new_id")
value=$(fingerprint_of "$new")
[ "$value" = "$fingerprint" ]
network_snapshot "$new" created
check_network_digest
printf '%s\n' "$new" | jq -e --arg image "$image" --arg cfg "$config" --arg plan "$plan" '
  .Config.Image == $image and
  (if .ImageManifestDescriptor.Digest then .ImageManifestDescriptor.Digest == ($image | split("@") | last) else .Image == $cfg end) and
  .Config.Labels["io.serverupdateops.docker.plan"] == $plan and .State.Status == "created"
' >/dev/null
[ "$(date +%s)" -lt "$expires" ]
check_original
check_active_settings() {
  active_record=$(inspect "$1") || return 1
  [ "$(fingerprint_of "$active_record")" = "$fingerprint" ] || return 1
  network_snapshot "$active_record" live || return 1
  check_network_digest
}
# Only touch containers by their exact IDs. Never remove either container.
stage=switch
if docker_local container stop -- "$old_id" >/dev/null &&
   docker_local container rename "$old_id" "$previous" >/dev/null &&
   docker_local container rename "$new_id" "$name" >/dev/null &&
   docker_local container start -- "$new_id" >/dev/null &&
   image_progress verifying_image && wait_ready "$new_id" "$allow_no_health" && check_active_settings "$new_id"; then
  emit applied
  exit
fi
# Restore the retained original if the target names can be recovered safely.
stage=restore
image_progress restoring_image
active=$(inspect "$name" 2>/dev/null | jq -r '.Id // ""')
if [ "$active" = "$new_id" ]; then
  docker_local container stop -- "$new_id" >/dev/null
  docker_local container rename "$new_id" "$candidate" >/dev/null
elif [ -n "$active" ] && [ "$active" != "$old_id" ]; then
  exit 1
fi
old=$(inspect "$old_id")
old_name=$(printf '%s\n' "$old" | jq -er '.Name')
if [ "$old_name" = "/$previous" ]; then
  docker_local container rename "$old_id" "$name" >/dev/null
else
  [ "$old_name" = "/$name" ]
fi
docker_local container start -- "$old_id" >/dev/null
wait_ready "$old_id" "$allow_no_health"
check_active_settings "$old_id"
emit restored`

type DockerUpdateRequest struct {
	Operation, Name, OldID, OldConfig, Fingerprint, Plan, Image, Config, Tracking string
	ExpiresAt                                                                     time.Time
	NetworkDigest                                                                 string
}

type DockerUpdateRuntime struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Config        string `json:"config"`
	Manifest      string `json:"manifest,omitempty"`
	Image         string `json:"image"`
	State         string `json:"state"`
	Health        string `json:"health"`
	Plan          string `json:"plan"`
	Fingerprint   string `json:"fingerprint"`
	Outcome       string `json:"outcome"`
	Retained      bool   `json:"retained"`
	Networks      string `json:"networks,omitempty"`
	NetworkDigest string `json:"network_digest,omitempty"`
}

func ValidDockerUpdateName(name string) bool {
	return dockerToken.MatchString(name) && !strings.HasPrefix(name, "suo-previous-") && !strings.HasPrefix(name, "suo-candidate-")
}

func (s SSH) RunDockerUpdate(ctx context.Context, destination, bastion, key string, request DockerUpdateRequest) (DockerUpdateRuntime, error) {
	if (request.NetworkDigest != "" && !rolloutwire.ValidDigest(request.NetworkDigest)) ||
		(!s.agentLocal && rolloutwire.ValidateHostKey(key) != nil) || !ValidDockerUpdateName(request.Name) ||
		!containerID.MatchString(request.OldID) || !registry.ValidDigest(request.OldConfig) {
		return DockerUpdateRuntime{}, ErrDockerUpdate
	}
	switch request.Operation {
	case "plan", "status":
		if (request.Operation == "plan" && request.Plan != "") ||
			(request.Operation == "status" && !rolloutwire.ValidDigest(request.Plan)) ||
			request.Fingerprint != "" || request.Image != "" || request.Config != "" || request.Tracking != "" || request.NetworkDigest != "" {
			return DockerUpdateRuntime{}, ErrDockerUpdate
		}
	case "apply":
		image, err := registry.ParseReference(request.Image)
		tracking, trackErr := registry.ParseReference(request.Tracking)
		if err != nil || trackErr != nil || !registry.ValidDigest(image.Selector) ||
			image.Registry != tracking.Registry || image.Repository != tracking.Repository ||
			!registry.ValidDigest(request.Config) || !rolloutwire.ValidDigest(request.Plan) ||
			!rolloutwire.ValidDigest(request.Fingerprint) || request.ExpiresAt.IsZero() {
			return DockerUpdateRuntime{}, ErrDockerUpdate
		}
		s.timeout = 6 * time.Minute
	default:
		return DockerUpdateRuntime{}, ErrDockerUpdate
	}
	s.hostKey = key
	lines := []string{request.Operation, request.Name, request.OldID, request.OldConfig, request.Fingerprint, request.Plan,
		strconv.FormatInt(request.ExpiresAt.Unix(), 10), request.Image, request.Config, request.Tracking, request.NetworkDigest}
	output, err := s.run(ctx, destination, bastion, dockerUpdateCommand, strings.Join(lines, "\n")+"\n")
	if err != nil {
		return DockerUpdateRuntime{}, errors.Join(ErrDockerUpdate, err)
	}
	if diagnostic := dockerUpdateDiagnostic(output); diagnostic != nil {
		return DockerUpdateRuntime{}, diagnostic
	}
	body, ok := strings.CutPrefix(strings.TrimSuffix(output, "\n"), "serverupdateops-docker-update-v1\t")
	var result DockerUpdateRuntime
	if !ok || strings.ContainsAny(body, "\r\n") || !decodeDockerRecord(body, &result) || !result.Valid() || result.Name != request.Name || result.NetworkDigest == "" ||
		(request.Operation == "plan" && result.Outcome != "eligible") ||
		(request.Operation == "status" && result.Outcome != "observed") ||
		(request.Operation == "apply" && result.Outcome != "applied" && result.Outcome != "restored") {
		return DockerUpdateRuntime{}, ErrDockerUpdate
	}
	return result, nil
}

func (r DockerUpdateRuntime) Valid() bool {
	if r.Networks != "" || r.NetworkDigest != "" {
		names := strings.Split(r.Networks, ",")
		if !rolloutwire.ValidDigest(r.NetworkDigest) || len(names) > 8 {
			return false
		}
		for index, name := range names {
			if !dockerToken.MatchString(name) || (index > 0 && names[index-1] >= name) {
				return false
			}
		}
	}
	return containerID.MatchString(r.ID) && ValidDockerUpdateName(r.Name) &&
		registry.ValidDigest(r.Config) && (r.Manifest == "" || registry.ValidDigest(r.Manifest)) && validImageReference(r.Image) &&
		rolloutwire.ValidDigest(r.Fingerprint) && dockerToken.MatchString(r.State) &&
		(r.Health == "" || dockerToken.MatchString(r.Health)) &&
		(r.Plan == "" || rolloutwire.ValidDigest(r.Plan))
}
