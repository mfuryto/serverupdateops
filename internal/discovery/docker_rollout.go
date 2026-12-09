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

// Inspect and create payloads stay on the SSH target. The web client receives
// only identity, a fingerprint and health evidence, never the container env.
const dockerUpdateCommand = `PATH=/usr/bin:/bin:/usr/local/bin
export PATH LC_ALL=C
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_CUSTOM_HEADERS
set -euf
umask 077
uid=$(id -u)
[ "$uid" -gt 0 ]
for field in operation name old_id old_config fingerprint plan expires image config tracking; do
  IFS= read -r "$field"
done
docker_local() { docker --config /proc/self/fd --host unix:///var/run/docker.sock "$@"; }
inspect() { docker_local container inspect --format '{{json .}}' -- "$1"; }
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
    (.Config.Healthcheck.Test[0] == "CMD" or .Config.Healthcheck.Test[0] == "CMD-SHELL") and
    ((.Config.Labels // {}) | keys | all(test("^(com\\.docker\\.(compose|swarm)\\.|io\\.kubernetes\\.)") | not)) and
    ($h.NetworkMode == "bridge" or $h.NetworkMode == "default") and
    ((.NetworkSettings.Networks // {}) | keys | all(. == "bridge")) and
    ((.NetworkSettings.Networks.bridge.IPAMConfig // {}) | length == 0) and
    ((.NetworkSettings.Networks.bridge.Links // []) | length == 0) and
    ((.NetworkSettings.Networks.bridge.Aliases // []) | length == 0) and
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
fingerprint_of() {
  canonical_json=$(printf '%s\n' "$1" | canonical) || return 1
  checksum=$(printf '%s\n' "$canonical_json" | sha256sum)
  printf '%s' "${checksum%% *}"
}
emit() {
  inspected=$(inspect "$name") || return 1
  value=$(fingerprint_of "$inspected") || return 1
  retained=false
  if [ -n "$plan" ] && inspect "$old_id" 2>/dev/null | jq -e --arg name "/$previous" --arg cfg "$old_config" '
    .Name == $name and .Image == $cfg and .State.Status == "exited"
  ' >/dev/null; then
    retained=true
  fi
  printf 'serverupdateops-docker-update-v1\t'
  printf '%s\n' "$inspected" | jq -ce --arg checksum "$value" --arg outcome "$1" --argjson retained "$retained" '
    {id:.Id, name:(.Name|ltrimstr("/")), config:.Image, image:.Config.Image, state:.State.Status,
     health:(.State.Health.Status // ""), plan:(.Config.Labels["io.serverupdateops.docker.plan"] // ""),
     fingerprint:$checksum, outcome:$outcome, retained:$retained}
  '
}
check_original() {
  source=$(inspect "$name") || return 1
  supported "$source" || return 1
  printf '%s\n' "$source" | jq -e --arg old "$old_id" --arg cfg "$old_config" --arg name "/$name" '
    .Name == $name and .Id == $old and .Image == $cfg and .State.Status == "running" and .State.Health.Status == "healthy"
  ' >/dev/null || return 1
  changed=$(docker_local container diff "$old_id") || return 1
  [ -z "$changed" ] || return 1
  if [ "$fingerprint" != "" ]; then
    value=$(fingerprint_of "$source") || return 1
    [ "$value" = "$fingerprint" ] || return 1
  fi
}
wait_healthy() {
  for _ in $(seq 1 60); do
    state=$(docker_local container inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' -- "$1") || return 1
    case "$state" in
      'running healthy') return 0 ;;
      'exited '*|'dead '*|'running unhealthy') return 1 ;;
    esac
    sleep 1
  done
  return 1
}
if [ "$operation" = status ]; then
  emit observed
  exit
fi
check_original
if [ "$operation" = plan ]; then
  emit eligible
  exit
fi
[ "$(date +%s)" -lt "$expires" ]
if ! candidate_config=$(docker_local image inspect --format '{{.Id}}' -- "$image" 2>/dev/null); then
  docker --host unix:///var/run/docker.sock image pull --quiet "$image" >/dev/null 2>&1
  candidate_config=$(docker_local image inspect --format '{{.Id}}' -- "$image")
fi
[ "$candidate_config" = "$config" ]
check_original
! inspect "$previous" >/dev/null 2>&1
! inspect "$candidate" >/dev/null 2>&1
# Create while the original is still active. Docker fills defaults from the
# new image, so verify the stored settings before stopping the old container.
new_id=$(printf '%s\n' "$source" |
  jq -ce --arg image "$image" --arg plan "$plan" --arg tracking "$tracking" '
    .Config + {HostConfig:.HostConfig} |
    .Image = $image |
    .Labels["io.serverupdateops.docker.plan"] = $plan |
    .Labels["io.serverupdateops.docker.tracking"] = $tracking
  ' |
  curl -q -fsS --noproxy '*' --unix-socket /var/run/docker.sock --max-time 30     -H 'Content-Type: application/json' --data-binary @-     "http://localhost/containers/create?name=$candidate" |
  jq -er '.Id | select(type == "string" and test("^[0-9a-f]{64}$"))')
new=$(inspect "$new_id")
value=$(fingerprint_of "$new")
[ "$value" = "$fingerprint" ]
printf '%s\n' "$new" | jq -e --arg image "$image" --arg cfg "$config" --arg plan "$plan" '
  .Config.Image == $image and .Image == $cfg and
  .Config.Labels["io.serverupdateops.docker.plan"] == $plan and .State.Status == "created"
' >/dev/null
[ "$(date +%s)" -lt "$expires" ]
check_original
# Only touch containers by their exact IDs. Never remove either container.
if docker_local container stop -- "$old_id" >/dev/null &&
   docker_local container rename "$old_id" "$previous" >/dev/null &&
   docker_local container rename "$new_id" "$name" >/dev/null &&
   docker_local container start -- "$new_id" >/dev/null &&
   wait_healthy "$new_id"; then
  emit applied
  exit
fi
# Restore the retained original if the target names can be recovered safely.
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
wait_healthy "$old_id"
emit restored`

type DockerUpdateRequest struct {
	Operation, Name, OldID, OldConfig, Fingerprint, Plan, Image, Config, Tracking string
	ExpiresAt                                                                     time.Time
}

type DockerUpdateRuntime struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Config      string `json:"config"`
	Image       string `json:"image"`
	State       string `json:"state"`
	Health      string `json:"health"`
	Plan        string `json:"plan"`
	Fingerprint string `json:"fingerprint"`
	Outcome     string `json:"outcome"`
	Retained    bool   `json:"retained"`
}

func ValidDockerUpdateName(name string) bool {
	return dockerToken.MatchString(name) && !strings.HasPrefix(name, "suo-previous-") && !strings.HasPrefix(name, "suo-candidate-")
}

func (s SSH) RunDockerUpdate(ctx context.Context, destination, bastion, key string, request DockerUpdateRequest) (DockerUpdateRuntime, error) {
	if rolloutwire.ValidateHostKey(key) != nil || !ValidDockerUpdateName(request.Name) ||
		!containerID.MatchString(request.OldID) || !registry.ValidDigest(request.OldConfig) {
		return DockerUpdateRuntime{}, ErrDockerUpdate
	}
	switch request.Operation {
	case "plan", "status":
		if (request.Operation == "plan" && request.Plan != "") ||
			(request.Operation == "status" && !rolloutwire.ValidDigest(request.Plan)) ||
			request.Fingerprint != "" || request.Image != "" || request.Config != "" || request.Tracking != "" {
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
		strconv.FormatInt(request.ExpiresAt.Unix(), 10), request.Image, request.Config, request.Tracking}
	output, err := s.run(ctx, destination, bastion, dockerUpdateCommand, strings.Join(lines, "\n")+"\n")
	if err != nil {
		return DockerUpdateRuntime{}, errors.Join(ErrDockerUpdate, err)
	}
	body, ok := strings.CutPrefix(strings.TrimSuffix(output, "\n"), "serverupdateops-docker-update-v1\t")
	var result DockerUpdateRuntime
	if !ok || strings.ContainsAny(body, "\r\n") || !decodeDockerRecord(body, &result) || !result.Valid() || result.Name != request.Name ||
		(request.Operation == "plan" && result.Outcome != "eligible") ||
		(request.Operation == "status" && result.Outcome != "observed") ||
		(request.Operation == "apply" && result.Outcome != "applied" && result.Outcome != "restored") {
		return DockerUpdateRuntime{}, ErrDockerUpdate
	}
	return result, nil
}

func (r DockerUpdateRuntime) Valid() bool {
	return containerID.MatchString(r.ID) && ValidDockerUpdateName(r.Name) &&
		registry.ValidDigest(r.Config) && validImageReference(r.Image) &&
		rolloutwire.ValidDigest(r.Fingerprint) && dockerToken.MatchString(r.State) &&
		(r.Health == "" || dockerToken.MatchString(r.Health)) &&
		(r.Plan == "" || rolloutwire.ValidDigest(r.Plan))
}
