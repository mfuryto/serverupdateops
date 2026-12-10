package discovery

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var (
	ErrDockerAccessSetup = errors.New("this action requires a local non-root account and a root-owned system Docker socket writable by the local docker group")
	ErrDockerAccessDrift = errors.New("the SSH account or Docker socket access changed; review it again")
	ErrDockerAccessSudo  = errors.New("sudo or usermod did not complete the Docker group change for the SSH account")
	ErrDockerAccessCheck = errors.New("Docker access could not be verified after dispatch; check access before requesting another change")
	dockerAccount        = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$`)
)

type DockerAccess struct {
	User  string `json:"user"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	State string `json:"state"`
}

const dockerAccessPrelude = `PATH=/usr/bin:/bin:/usr/local/bin
export PATH LC_ALL=C
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_CUSTOM_HEADERS
docker_access() {
  account=$(id -un) && uid=$(id -u) && groups=$(id -G) || return 1
  [ "$uid" -gt 0 ] || return 1
  awk -F: -v name="$account" -v uid="$uid" '$1 == name && $3 == uid {n++} END {exit n != 1}' /etc/passwd || return 1
  gid=$(awk -F: '$1 == "docker" && $3 ~ /^[0-9]+$/ && $3 > 0 {gid=$3; n++} END {if (n != 1) exit 1; print gid}' /etc/group) || return 1
  socket=/var/run/docker.sock
  [ "$(find "$socket" -maxdepth 0 -type s -uid 0 -gid "$gid" -perm -0020 -print 2>/dev/null)" = "$socket" ] || return 1
  if ! command -v docker >/dev/null 2>&1; then state=no_client; return; fi
  if response=$(docker --config /proc/self/fd --host unix:///var/run/docker.sock version --format '{{.Server.Version}}' 2>&1); then
    case " $groups " in *" $gid "*) state=verified;; *) state=already_accessible;; esac
  else
    case " $groups " in *" $gid "*) state=blocked; return;; esac
    case "$response" in *'permission denied'*) state=eligible;; *) state=daemon_unavailable;; esac
  fi
}
`

const dockerAccessProbe = dockerAccessPrelude + `
printf 'serverupdateops-docker-access-v1\n'
if ! docker_access; then printf 'unsupported\n'; exit 0; fi
printf '%s\n' "$account" "$uid" "$gid" "$state"
`

func (s SSH) InspectDockerAccess(ctx context.Context, destination, bastion, key string) (DockerAccess, error) {
	if err := rolloutwire.ValidateHostKey(key); err != nil {
		return DockerAccess{}, err
	}
	s.hostKey = key
	output, err := s.runBounded(ctx, destination, bastion, dockerAccessProbe, "", 2048)
	if err != nil {
		return DockerAccess{}, err
	}
	return parseDockerAccess(output)
}

func parseDockerAccess(output string) (DockerAccess, error) {
	body, ok := strings.CutPrefix(output, "serverupdateops-docker-access-v1\n")
	if !ok {
		return DockerAccess{}, ErrDockerData
	}
	if body == "unsupported\n" {
		return DockerAccess{}, ErrDockerAccessSetup
	}
	fields := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(fields) != 4 || !dockerAccount.MatchString(fields[0]) {
		return DockerAccess{}, ErrDockerData
	}
	uid, uidErr := strconv.ParseUint(fields[1], 10, 32)
	gid, gidErr := strconv.ParseUint(fields[2], 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return DockerAccess{}, ErrDockerData
	}
	switch fields[3] {
	case "eligible", "verified", "already_accessible", "blocked", "no_client", "daemon_unavailable":
		return DockerAccess{User: fields[0], UID: uint32(uid), GID: uint32(gid), State: fields[3]}, nil
	default:
		return DockerAccess{}, ErrDockerData
	}
}

func (s SSH) GrantDockerAccess(ctx context.Context, destination, bastion, key string, reviewed DockerAccess) (DockerAccess, error) {
	if err := rolloutwire.ValidateHostKey(key); err != nil {
		return DockerAccess{}, err
	}
	if !dockerAccount.MatchString(reviewed.User) || reviewed.UID == 0 || reviewed.GID == 0 || reviewed.State != "eligible" {
		return DockerAccess{}, ErrDockerAccessDrift
	}
	s.hostKey = key
	// No privileged shell. The account name is restricted before it enters this fixed command.
	args := "/usr/sbin/usermod -aG docker -- " + reviewed.User
	sudo := "/usr/bin/sudo -n -k -u root -- " + args
	var exchange *sudoExchange
	if len(routePassword(ctx, destination, bastion).Sudo) != 0 {
		prompt := "serverupdateops-sudo-" + hex.EncodeToString(randomChallenge()) + ":"
		sudo = "/usr/bin/sudo -S -k -u root -p " + prompt + " -- " + args
		exchange = &sudoExchange{prompt: []byte(prompt), events: make(chan bool, 4)}
	}
	command := dockerAccessPrelude + "if ! docker_access || [ \"$account\" != " + reviewed.User +
		" ] || [ \"$uid\" != " + strconv.FormatUint(uint64(reviewed.UID), 10) +
		" ] || [ \"$gid\" != " + strconv.FormatUint(uint64(reviewed.GID), 10) + ` ] || [ "$state" != eligible ]; then
  printf 'drift\n'
  exit 0
fi
if ` + sudo + `; then printf 'applied\n'; else printf 'sudo_failed\n'; fi
`
	output, err := s.runSSH(ctx, destination, bastion, command, "", 2048, exchange)
	if err == nil && output == "drift\n" {
		return DockerAccess{}, ErrDockerAccessDrift
	}
	// Reconnect even if SSH lost the command reply. Never retry the mutation here.
	observed, checkErr := s.InspectDockerAccess(ctx, destination, bastion, key)
	if checkErr == nil && observed.User == reviewed.User && observed.UID == reviewed.UID &&
		observed.GID == reviewed.GID && observed.State == "verified" {
		return observed, nil
	}
	if checkErr == nil && observed == reviewed && (errors.Is(err, ErrSudoAuth) || err == nil && output == "sudo_failed\n") {
		return DockerAccess{}, ErrDockerAccessSudo
	}
	return DockerAccess{}, ErrDockerAccessCheck
}
