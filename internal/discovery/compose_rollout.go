package discovery

import (
	"context"
	"errors"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/registry"
)

// The remote program is fixed. All selected paths, digests and identifiers
// travel as validated lines on stdin and are passed to Docker as arguments.
const composeTransactionCommand = `PATH=/usr/bin:/bin:/usr/local/bin
export PATH LC_ALL=C
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_CUSTOM_HEADERS
unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_IGNORE_ORPHANS
COMPOSE_REMOVE_ORPHANS=false
export COMPOSE_REMOVE_ORPHANS
set -eu
set -f
umask 077
uid=$(id -u)
[ "$uid" -gt 0 ] || exit 1
read_line() { IFS= read -r "$1"; }
read_line operation
read_line directory
read_line project
read_line service
read_line registration
read_line model
read_line expires
read_line from_id
read_line from_config
read_line from_ref
read_line to_ref
read_line to_config
read_line allow_no_health
read_line count
compose_block() {
    if [ "$operation" = model ]; then
        printf 'serverupdateops-compose-block-v1\t%s\n' "$1"
        exit 0
    fi
    exit 1
}
[ "$(realpath -e -- "$directory")" = "$directory" ] && [ -d "$directory" ] && cd -- "$directory" || compose_block files
docker_local() { docker --config /proc/self/fd --host unix:///var/run/docker.sock "$@"; }
compose_local() { docker_local compose --project-name "$project" --project-directory "$directory" "$@"; }
if [ "$operation" = model ]; then
    command -v jq >/dev/null 2>&1 || compose_block jq
    docker_local compose version >/dev/null 2>&1 || compose_block plugin
fi
lockdir=/tmp/serverupdateops-compose-$uid
mkdir -m 700 -- "$lockdir" 2>/dev/null || :
[ ! -L "$lockdir" ] && [ "$(stat -c '%u:%a:%F' -- "$lockdir")" = "$uid:700:directory" ] || exit 1
# Compose project names share the same namespace on the local daemon.
lock=$(printf '%s\n' "$project" | sha256sum)
lockfile="$lockdir/${lock%% *}.lock"
[ ! -L "$lockfile" ] || exit 1
exec 9>>"$lockfile"
flock -w 5 9 || exit 1
work=$(mktemp -d "$lockdir/work.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
set --
while [ "$count" -gt 0 ]; do
    read_line file
    read_line expected
    [ "$(realpath -e -- "$file")" = "$file" ] && [ -f "$file" ] || compose_block files
    [ "$(stat -c %s -- "$file")" -le 2097152 ] || compose_block files
    actual=$(sha256sum -- "$file") || compose_block files
    [ "${actual%% *}" = "$expected" ] || compose_block files
    set -- "$@" -f "$file"
    count=$((count - 1))
done
compose_local "$@" config --format json >"$work/base" || compose_block render
[ "$(stat -c %s -- "$work/base")" -le 2097152 ] || compose_block render
if [ "$operation" = model ]; then
    jq -e --arg s "$service" '.services[$s] != null' "$work/base" >/dev/null || compose_block service
fi
jq -ceS --arg s "$service" '
  select(.services[$s] != null) |
  select((.services[$s].scale // 1) == 1 and (.services[$s].deploy.replicas // 1) == 1) |
  select(.services[$s] | has("build") or has("provider") or has("post_start") or has("pre_stop") or has("env_file") or has("label_file") or has("configs") or has("secrets") or has("develop") | not)
' "$work/base" >"$work/canonical" || compose_block configuration
digest=$(sha256sum -- "$work/canonical")
digest=${digest%% *}
if [ "$operation" = model ]; then
    printf 'compose-model-v1\t%s\n' "$digest"
    exit 0
fi
[ "$digest" = "$model" ] || exit 1

observe() {
    ids=$(docker_local container ls --all --quiet --no-trunc \
        --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=$service") || return 1
    set -- $ids
    [ "$#" -eq 1 ] || return 1
    container=$1
    docker_local container inspect --format '{{json .}}' -- "$container" | jq -ce \
        --arg d "$directory" --arg p "$project" --arg s "$service" '
        select(.Config.Labels["com.docker.compose.project"] == $p and
               .Config.Labels["com.docker.compose.service"] == $s and
               .Config.Labels["com.docker.compose.project.working_dir"] == $d and
               ((.Config.Labels["com.docker.compose.oneoff"] // "") | ascii_downcase) != "true") |
        {id:.Id, config:.Image, image:.Config.Image, state:.State.Status,
         health:(.State.Health.Status // ""), registration:(.Config.Labels["io.serverupdateops.compose.registration"] // "")} +
        (if .ImageManifestDescriptor.Digest then {manifest:.ImageManifestDescriptor.Digest} else {} end)'
}
check_running_without_health() {
    sample_id=$(printf '%s\n' "$row" | jq -er .id) || return 1
    sample_format='{{.State.Status}} {{.State.StartedAt}} {{.RestartCount}}'
    first=$(docker_local container inspect --format "$sample_format" -- "$sample_id") || return 1
    case "$first" in 'running '*) ;; *) return 1 ;; esac
    sleep 3
    next=$(docker_local container inspect --format "$sample_format" -- "$sample_id") || return 1
    [ "$first" = "$next" ]
}
has_no_health() { printf '%s\n' "$row" | jq -e '.health == "" or .health == "none"' >/dev/null; }
if [ "$operation" = status ]; then
    row=$(observe)
    if [ "$allow_no_health" = true ] && has_no_health; then
        check_running_without_health
        row=$(observe)
        [ "$(printf '%s\n' "$row" | jq -er .id)" = "$sample_id" ]
    fi
    printf 'compose-transaction-v1\tobserved\t%s\n' "$row"
    exit 0
fi
check_source() {
    row=$(observe) || return 1
    printf '%s\n' "$row" | jq -e --arg id "$from_id" --arg cfg "$from_config" \
        --arg op "$operation" --arg ref "$from_ref" --arg reg "$registration" --argjson allow "$allow_no_health" '
        .id == $id and
        (if $op == "apply" then .config == $cfg and .state == "running" and
            (.health == "healthy" or ($allow and (.health == "" or .health == "none")))
         else .image == $ref and .registration == $reg and
           (if .manifest then .manifest == ($ref | split("@") | last) else .config == $cfg end) end)' >/dev/null
}
check_time() { [ "$operation" = rollback ] || [ "$(date +%s)" -lt "$expires" ]; }
check_source
check_time
# Freeze the effective preflight model in Compose JSON. Compose serializes
# its interpolation escapes. Verify the model is unchanged by reloading.
jq -ceS --arg s "$service" --arg image "$to_ref" --arg reg "$registration" '
    .services[$s].image = $image |
    .services[$s].pull_policy = "never" |
    .services[$s].labels["io.serverupdateops.compose.registration"] = $reg
' "$work/canonical" >"$work/expected"
compose_local --env-file /dev/null -f - config --format json <"$work/expected" >"$work/reloaded"
jq -ceS . "$work/reloaded" >"$work/reloaded-canonical"
cmp -s "$work/expected" "$work/reloaded-canonical" || exit 1
# Resolve the exact pinned reference on the same daemon that will run it.
# Pull uses the SSH account's remote Docker credentials, when needed.
image_progress() { printf 'serverupdateops-image-stage-v1 %s\n' "$1" >&2 || :; }
if [ "$operation" = rollback ]; then image_progress restoring_image; fi
if ! image_metadata=$(docker_local image inspect --format '{{json .}}' -- "$to_ref" 2>/dev/null); then
    image_progress pulling_image
    docker --host unix:///var/run/docker.sock image pull --quiet "$to_ref" >/dev/null 2>&1
    image_metadata=$(docker_local image inspect --format '{{json .}}' -- "$to_ref")
fi
printf '%s\n' "$image_metadata" | jq -e --arg config "$to_config" --arg manifest "${to_ref##*@}" '
    if .Descriptor.Digest then .Descriptor.Digest == $manifest else .Id == $config end
' >/dev/null
check_time
check_source
outcome=applied
if [ "$operation" = apply ]; then image_progress replacing_container; else image_progress restoring_image; fi
compose_local --env-file /dev/null -f - up --no-deps --no-build --pull never --wait --wait-timeout 60 -- "$service" <"$work/expected" >/dev/null 2>&1 || outcome=failed
image_progress verifying_image
row=$(observe)
if [ "$outcome" = applied ] && [ "$allow_no_health" = true ] && has_no_health; then
    if check_running_without_health; then
        row=$(observe)
        [ "$(printf '%s\n' "$row" | jq -er .id)" = "$sample_id" ] || outcome=failed
    else
        outcome=failed
        row=$(observe)
    fi
fi
printf 'compose-transaction-v1\t%s\t%s\n' "$outcome" "$row"`

var (
	ErrComposeTransaction = errors.New("Compose transaction or rendered model could not be verified on the remote host")
)

type ComposeModelDiagnostic string

func (e ComposeModelDiagnostic) Error() string { return string(e) }

func composeModelDiagnostic(output string) error {
	switch output {
	case "serverupdateops-compose-block-v1\tjq\n":
		return ComposeModelDiagnostic("Install jq on the host. The agent needs it to verify Compose configuration.")
	case "serverupdateops-compose-block-v1\tplugin\n":
		return ComposeModelDiagnostic("The agent could not run docker compose. Install or repair the Docker Compose v2 plugin on the host.")
	case "serverupdateops-compose-block-v1\tfiles\n":
		return ComposeModelDiagnostic("The Compose project files could not be verified or changed during the check. Check the stack again.")
	case "serverupdateops-compose-block-v1\trender\n":
		return ComposeModelDiagnostic("Docker Compose could not render the project as JSON. Run docker compose config in the project directory with the same files and check its error.")
	case "serverupdateops-compose-block-v1\tservice\n":
		return ComposeModelDiagnostic("The running service is missing from the rendered Compose project. Check the project files and any required profiles.")
	case "serverupdateops-compose-block-v1\tconfiguration\n":
		return ComposeModelDiagnostic("The rendered service uses unsupported settings for an image update. Check replicas, build settings, lifecycle hooks, configuration files and secrets.")
	default:
		return nil
	}
}

type ComposeTransaction struct {
	Operation          string
	Files              ComposeFiles
	Project            string
	Service            string
	Registration       string
	ModelSHA256        string
	ExpiresAt          time.Time
	SourceID           string
	SourceConfig       string
	SourceImage        string
	Image              string
	Config             string
	AllowNoHealthcheck bool `json:"allow_no_healthcheck,omitempty"`
}

type ComposeRuntime struct {
	Outcome      string `json:"outcome"`
	ID           string `json:"id"`
	Config       string `json:"config"`
	Manifest     string `json:"manifest,omitempty"`
	Image        string `json:"image"`
	State        string `json:"state"`
	Health       string `json:"health"`
	Registration string `json:"registration"`
}

func (s SSH) InspectComposeModel(ctx context.Context, destination, bastion string, request ComposeTransaction) (string, error) {
	request.Operation = "model"
	output, err := s.runComposeTransaction(ctx, destination, bastion, request)
	if err != nil {
		return "", err
	}
	if diagnostic := composeModelDiagnostic(output); diagnostic != nil {
		return "", diagnostic
	}
	digest, ok := strings.CutPrefix(strings.TrimSuffix(output, "\n"), "compose-model-v1\t")
	if !ok || !containerID.MatchString(digest) {
		return "", ErrComposeTransaction
	}
	return digest, nil
}

func (s SSH) RunComposeTransaction(ctx context.Context, destination, bastion string, request ComposeTransaction) (ComposeRuntime, error) {
	if request.Operation != "apply" && request.Operation != "rollback" && request.Operation != "status" {
		return ComposeRuntime{}, ErrComposeTransaction
	}
	output, err := s.runComposeTransaction(ctx, destination, bastion, request)
	if err != nil {
		return ComposeRuntime{}, err
	}
	return parseComposeRuntime(output, request.Operation)
}

func parseComposeRuntime(output, operation string) (ComposeRuntime, error) {
	frame, ok := strings.CutPrefix(strings.TrimSuffix(output, "\n"), "compose-transaction-v1\t")
	outcome, body, found := strings.Cut(frame, "\t")
	if !ok || !found || strings.ContainsAny(body, "\r\n") ||
		(operation == "status" && outcome != "observed") ||
		(operation != "status" && outcome != "applied" && outcome != "failed") {
		return ComposeRuntime{}, ErrComposeTransaction
	}
	var result ComposeRuntime
	if !decodeDockerRecord(body, &result) || result.Outcome != "" || !containerID.MatchString(result.ID) ||
		!dockerDigest.MatchString(result.Config) || !validImageReference(result.Image) || !dockerToken.MatchString(result.State) ||
		(result.Manifest != "" && !dockerDigest.MatchString(result.Manifest)) ||
		(result.Health != "" && !dockerToken.MatchString(result.Health)) ||
		(result.Registration != "" && !containerID.MatchString(result.Registration)) {
		return ComposeRuntime{}, ErrComposeTransaction
	}
	result.Outcome = outcome
	return result, nil
}

func (s SSH) runComposeTransaction(ctx context.Context, destination, bastion string, request ComposeTransaction) (string, error) {
	files := make([]string, 0, len(request.Files.Files))
	for _, file := range request.Files.Files {
		if !containerID.MatchString(file.SHA256) || path.Clean(file.Path) != file.Path {
			return "", ErrComposeTransaction
		}
		files = append(files, file.Path)
	}
	if !ValidComposePaths(request.Files.Directory, files) || path.Clean(request.Files.Directory) != request.Files.Directory ||
		!dockerToken.MatchString(request.Project) || !dockerToken.MatchString(request.Service) ||
		!containerID.MatchString(request.Registration) {
		return "", ErrComposeTransaction
	}
	if request.Operation != "model" && !containerID.MatchString(request.ModelSHA256) {
		return "", ErrComposeTransaction
	}
	if request.Operation == "apply" || request.Operation == "rollback" {
		ref, err := registry.ParseReference(request.Image)
		if err != nil || !registry.ValidDigest(ref.Selector) || !dockerDigest.MatchString(request.Config) ||
			!containerID.MatchString(request.SourceID) || !dockerDigest.MatchString(request.SourceConfig) {
			return "", ErrComposeTransaction
		}
	}
	if request.SourceImage != "" {
		ref, err := registry.ParseReference(request.SourceImage)
		if err != nil || !registry.ValidDigest(ref.Selector) {
			return "", ErrComposeTransaction
		}
	}
	if request.Operation == "apply" && request.ExpiresAt.IsZero() {
		return "", ErrComposeTransaction
	}
	lines := []string{request.Operation, request.Files.Directory, request.Project, request.Service, request.Registration,
		request.ModelSHA256, strconv.FormatInt(request.ExpiresAt.Unix(), 10), request.SourceID, request.SourceConfig,
		request.SourceImage, request.Image, request.Config, strconv.FormatBool(request.AllowNoHealthcheck), strconv.Itoa(len(files))}
	for _, file := range request.Files.Files {
		lines = append(lines, file.Path, file.SHA256)
	}
	// Allow for pulling a bounded, already approved image and waiting for health.
	if request.Operation == "apply" || request.Operation == "rollback" {
		s.timeout = 5 * time.Minute
	}
	output, err := s.run(ctx, destination, bastion, composeTransactionCommand, strings.Join(lines, "\n")+"\n")
	if err != nil {
		return "", errors.Join(ErrComposeTransaction, err)
	}
	return output, nil
}
