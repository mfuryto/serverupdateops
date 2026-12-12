package discovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var agentLogin = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}$`)
var (
	ErrAgentArchitecture = errors.New("agent installation supports Linux amd64, arm64 and 32-bit ARMv6 or newer")
	ErrAgentCompanion    = errors.New("the matching agent binary is missing, unsafe or from a different build; update the client with its companion agent binaries")
	ErrAgentBinary       = errors.New("install a static ServerUpdateOps build (CGO_ENABLED=0) before enrolling a host agent")
	ErrAgentInstall      = errors.New("agent enrollment failed; check administrator access, Python 3, systemd and any existing enrollment")
	ErrAgentDependency   = errors.New("APT could not install or verify jq. Check the server's configured repositories and any active package operations, then retry the agent installation")
	ErrAgentBusy         = errors.New("an agent request is active or its outcome is unresolved; wait for it to finish or reconcile it before re-enrolling")
)

// The root bootstrap is a fixed program. The operator's authorized sudo
// installation verifies the controller executable before placing it on disk.
const agentBootstrap = `
import hashlib, json, os, re, shutil, stat, subprocess, sys, tempfile

root = "/var/lib/serverupdateops-agent"
binary = "/usr/libexec/serverupdateops-agent"
rule = "/etc/sudoers.d/serverupdateops-agent"
os.umask(0o077)
os.write(2, b"SERVERUPDATEOPS_APT_HELPER_READY_1\n")
header = json.loads(sys.stdin.buffer.readline(4096))
key = header["key"]
user = header["user"]
reenroll = header.get("reenroll", False)
assert type(reenroll) is bool
assert re.fullmatch("[a-f0-9]{64}", key)
assert re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", user)
assert os.geteuid() == 0
direct_root = user == "root"
if direct_root:
    assert not os.environ.get("SUDO_USER")
else:
    assert os.environ.get("SUDO_USER") == user
assert 0 < header["size"] <= 48 * 1024 * 1024
assert re.fullmatch("[a-f0-9]{64}", header["sha256"])

def protected_dir(path):
    for part in [path, *list_parents(path)]:
        s = os.lstat(part)
        assert stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o022 == 0

def list_parents(path):
    while path != "/":
        path = os.path.dirname(path)
        yield path

def protected_file(path, mode):
    s = os.lstat(path)
    assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == mode

def atomic(path, data, mode, verify=None):
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(path), delete=False) as f:
        staged = f.name
        try:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            if verify:
                verify(staged)
            os.replace(staged, path)
        finally:
            if os.path.exists(staged):
                os.unlink(staged)

protected_dir("/usr")
os.makedirs("/usr/libexec", mode=0o755, exist_ok=True)
protected_dir("/usr/libexec")
if direct_root:
    assert not os.path.lexists(rule)
else:
    protected_dir("/etc/sudoers.d")
protected_dir("/var/lib")
os.makedirs(root, mode=0o700, exist_ok=True)
protected_dir(root)
assert stat.S_IMODE(os.lstat(root).st_mode) == 0o700
import fcntl
def lock_file(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    protected_file(path, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        busy()
    return fd

def busy():
    print("serverupdateops-agent-busy-v1")
    sys.exit(0)

lock = lock_file(root + "/installation.lock")
controller = root + "/controller.key"
owner = root + "/operator"
for file, expected in [(controller, key), (owner, user)]:
    if os.path.lexists(file):
        protected_file(file, 0o600)
        with open(file, encoding="ascii") as stored:
            value = stored.read(128)
        if reenroll and file == controller:
            assert re.fullmatch("[a-f0-9]{64}", value)
        else:
            assert value == expected
data = sys.stdin.buffer.read(header["size"])
assert len(data) == header["size"] and not sys.stdin.buffer.read(1)
assert hashlib.sha256(data).hexdigest() == header["sha256"]
fragment = ("%s ALL=(root) NOPASSWD: %s agent-rpc\n" % (user, binary)).encode("ascii")
def verify_rule(path):
    subprocess.run(["/usr/sbin/visudo", "-cf", path], check=True, stdout=subprocess.DEVNULL)

def ensure_jq():
    apt = "/usr/bin/apt-get"
    path = "/usr/bin:/bin:/usr/local/bin"
    if shutil.which("jq", path=path) or not os.access(apt, os.X_OK):
        return
    flags = [
        "-o", "APT::Get::AllowUnauthenticated=false",
        "-o", "Acquire::AllowInsecureRepositories=false",
        "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
        "-o", "DPkg::Lock::Timeout=30",
        "-o", "APT::Ignore-Hold=false",
        "-o", "APT::Get::allow-change-held-packages=false",
        "-o", "APT::Get::allow-downgrades=false",
    ]
    env = {"HOME": "/root", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
           "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
    try:
        for args in (["update"], ["--assume-yes", "--no-remove", "--no-install-recommends",
                                  "-o", "Dpkg::Options::=--force-confold", "install", "jq"]):
            subprocess.run([apt, *flags, *args], check=True, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        jq = shutil.which("jq", path=path)
        if not jq:
            raise FileNotFoundError("jq")
        subprocess.run([jq, "--version"], check=True, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        print("serverupdateops-agent-dependency-v1")
        sys.exit(0)

if os.path.lexists(rule):
    protected_file(rule, 0o440)
    with open(rule, "rb") as current:
        assert current.read() == fragment
if reenroll:
    for path, mode in [(binary, 0o755), (controller, 0o600), (owner, 0o600)]:
        protected_file(path, mode)
    if not direct_root:
        protected_file(rule, 0o440)
if os.path.lexists(binary):
    protected_file(binary, 0o755)
    assert os.path.exists(controller) and os.path.exists(owner)
    state_lock = lock_file(root + "/.lock")
    latest = root + "/current.json"
    if os.path.lexists(latest):
        protected_file(latest, 0o600)
        with open(latest, encoding="ascii") as saved:
            identifier = json.load(saved)
        assert re.fullmatch("[a-f0-9]{64}", identifier)
        job = root + "/" + identifier + ".json"
        protected_file(job, 0o600)
        with open(job, encoding="utf-8") as saved:
            if json.load(saved)["response"]["state"] == "running":
                busy()
if reenroll:
    # A legacy RPC can have read the old key before taking the state lock
    # to reserve a job. Let those processes exit before replacing the key.
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                image = os.readlink("/proc/" + pid + "/exe")
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            if image in (binary, binary + " (deleted)"):
                busy()
    if not direct_root:
        verify_rule(rule)
    atomic(binary, data, 0o755)
    atomic(controller, key.encode("ascii"), 0o600)
else:
    ensure_jq()
    atomic(controller, key.encode("ascii"), 0o600)
    atomic(owner, user.encode("ascii"), 0o600)
    atomic(binary, data, 0o755)
    if not direct_root:
        atomic(rule, fragment, 0o440, verify_rule)
print("serverupdateops-agent-installed-v1")
`

func (s SSH) InstallHostAgent(ctx context.Context, destination, bastion, key, secret string) error {
	return s.installHostAgent(ctx, destination, bastion, key, secret, false)
}

func (s SSH) ReenrollHostAgent(ctx context.Context, destination, bastion, key, secret string) error {
	return s.installHostAgent(ctx, destination, bastion, key, secret, true)
}

func (s SSH) installHostAgent(ctx context.Context, destination, bastion, key, secret string, reenroll bool) error {
	peer, err := s.agentInstallTarget(ctx, destination, bastion, key, secret)
	if err != nil {
		return err
	}
	binary, err := agentBinaryFor(peer)
	if err != nil {
		return err
	}
	defer binary.Close()
	return s.writeHostAgentBinary(ctx, destination, bastion, key, secret, peer, binary, reenroll)
}

// InstallHostAgentBinary accepts a locally trusted, matching Linux executable.
func (s SSH) InstallHostAgentBinary(ctx context.Context, destination, bastion, key, secret string, binary io.Reader) error {
	return s.installHostAgentBinary(ctx, destination, bastion, key, secret, binary, false)
}

// ReenrollHostAgentBinary replaces the controller key on an idle existing agent.
func (s SSH) ReenrollHostAgentBinary(ctx context.Context, destination, bastion, key, secret string, binary io.Reader) error {
	return s.installHostAgentBinary(ctx, destination, bastion, key, secret, binary, true)
}

func (s SSH) installHostAgentBinary(ctx context.Context, destination, bastion, key, secret string, binary io.Reader, reenroll bool) error {
	peer, err := s.agentInstallTarget(ctx, destination, bastion, key, secret)
	if err != nil {
		return err
	}
	return s.writeHostAgentBinary(ctx, destination, bastion, key, secret, peer, binary, reenroll)
}

func (s SSH) agentInstallTarget(ctx context.Context, destination, bastion, key, secret string) (agentInstallPeer, error) {
	if rolloutwire.ValidateHostKey(key) != nil || !agentwire.Token(secret) {
		return agentInstallPeer{}, ErrAgentUnavailable
	}
	s.hostKey = key
	account := `[ "$(id -u)" -gt 0 ]`
	directRoot := target.ExplicitRoot(destination)
	if directRoot {
		account = `[ "$(id -u)" -eq 0 ]`
	}
	output, err := s.runBounded(ctx, destination, bastion, `PATH=/usr/bin:/bin; export PATH; `+account+
		` && id -un && uname -s && uname -m && getconf LONG_BIT && test -x /usr/bin/python3 && test -x /usr/bin/systemd-run`, "", 2048)
	if err != nil {
		return agentInstallPeer{}, errors.Join(err, ErrAgentInstall)
	}
	peer, err := parseAgentInstallTarget(output)
	if err != nil {
		return agentInstallPeer{}, err
	}
	if (peer.user == "root") != directRoot {
		return agentInstallPeer{}, ErrAgentInstall
	}
	return peer, nil
}

// HostAgentMatches checks the installed executable against the same local
// architecture-specific artifact that installation would use.
func (s SSH) HostAgentMatches(ctx context.Context, destination, bastion, key string) (bool, error) {
	if rolloutwire.ValidateHostKey(key) != nil {
		return false, ErrAgentUnavailable
	}
	s.hostKey = key
	output, err := s.runBounded(ctx, destination, bastion,
		`PATH=/usr/bin:/bin; export PATH; id -un && uname -s && uname -m && getconf LONG_BIT && sha256sum -- `+agentwire.Path, "", 2048)
	if err != nil {
		return false, err
	}
	return matchAgentArtifact(output, agentBinaryFor)
}

func matchAgentArtifact(output string, openBinary func(agentInstallPeer) (*os.File, error)) (bool, error) {
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != 5 {
		return false, ErrAgentUnavailable
	}
	digest, ok := strings.CutSuffix(lines[4], "  "+agentwire.Path)
	if !ok || !agentwire.Token(digest) {
		return false, ErrAgentUnavailable
	}
	peer, err := parseAgentInstallTarget(strings.Join(lines[:4], "\n"))
	if err != nil {
		return false, err
	}
	binary, err := openBinary(peer)
	if err != nil {
		return false, err
	}
	defer binary.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(binary, agentwire.MaxBinary+1))
	if err != nil || n == 0 || n > agentwire.MaxBinary {
		return false, ErrAgentBinary
	}
	return digest == hex.EncodeToString(hash.Sum(nil)), nil
}

func (s SSH) writeHostAgentBinary(ctx context.Context, destination, bastion, key, secret string, peer agentInstallPeer, binary io.Reader, reenroll bool) error {
	data, err := io.ReadAll(io.LimitReader(binary, agentwire.MaxBinary+1))
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > agentwire.MaxBinary {
		return ErrAgentUnavailable
	}
	if err := validateAgentELF(bytes.NewReader(data), peer); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	header, err := json.Marshal(map[string]any{"user": peer.user, "key": secret, "size": len(data), "sha256": hex.EncodeToString(sum[:]), "reenroll": reenroll})
	if err != nil {
		return err
	}
	s.timeout = 6 * time.Minute
	s.hostKey = key
	command := "/usr/bin/python3 -I -S -c '" + strings.ReplaceAll(agentBootstrap, "'", "'\"'\"'") + "'"
	input := string(header) + "\n" + string(data)
	var output string
	if target.ExplicitRoot(destination) {
		output, err = s.runBounded(ctx, destination, bastion, `[ "$(id -u)" -eq 0 ] && exec `+command, input, outputLimit)
	} else {
		output, err = s.runPrivileged(ctx, destination, bastion, command, input)
	}
	if err != nil {
		return errors.Join(err, ErrAgentInstall)
	}
	switch output {
	case "serverupdateops-agent-installed-v1\n":
		return nil
	case "serverupdateops-agent-busy-v1\n":
		return ErrAgentBusy
	case "serverupdateops-agent-dependency-v1\n":
		return ErrAgentDependency
	default:
		return ErrAgentInstall
	}
}
