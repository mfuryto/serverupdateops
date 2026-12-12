package discovery

import (
	"context"
	"errors"
	"regexp"
)

const pythonInventoryCommand = `PATH=/usr/bin:/bin; export PATH
[ "$(id -u)" -gt 0 ] || exit 1
exec /usr/bin/python3 -I -S - <<'PY'
import email.parser, glob, json, os, re, stat
limit = 200
account = os.path.expanduser("~")
roots = [
    ("local", "/usr/local/lib/python*/*-packages"),
    ("user", account + "/.local/lib/python*/site-packages"),
    ("pipx", account + "/.local/share/pipx/venvs/*/lib/python*/site-packages"),
    ("pipx", account + "/.local/pipx/venvs/*/lib/python*/site-packages"),
]
rows = set()
truncated = False
checked = 0
for scope, pattern in roots:
    for folder in glob.iglob(glob.escape(account) + pattern[len(account):] if scope != "local" else pattern):
        for suffix in ("*.dist-info/METADATA", "*.egg-info/PKG-INFO", "*.egg-info"):
            for path in glob.iglob(glob.escape(folder) + "/" + suffix):
                checked += 1
                if checked > 800 or len(rows) >= limit:
                    truncated = True
                    break
                try:
                    parent = os.path.dirname(path)
                    if not os.path.realpath(parent).startswith(os.path.realpath(folder) + "/") and os.path.realpath(parent) != os.path.realpath(folder):
                        continue
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    with os.fdopen(fd, "rb") as metadata:
                        if not stat.S_ISREG(os.fstat(metadata.fileno()).st_mode):
                            continue
                        header = email.parser.BytesHeaderParser().parsebytes(metadata.read(16384))
                    name, version = header.get("Name", ""), header.get("Version", "")
                    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._!+-]{0,95}", version):
                        rows.add((name, version, scope))
                except (OSError, ValueError, UnicodeError):
                    continue
            if truncated:
                break
        if truncated:
            break
    if truncated:
        break
print(json.dumps({"packages": [{"name": name, "version": version, "scope": scope} for name, version, scope in sorted(rows)], "truncated": truncated}))
PY`

type PythonPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Scope   string `json:"scope"`
}

type PythonInventory struct {
	Packages  []PythonPackage `json:"packages"`
	Truncated bool            `json:"truncated"`
}

var pythonName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var pythonVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._!+-]{0,95}$`)

// InspectPythonPackages reads package metadata over SSH without importing packages.
func (s SSH) InspectPythonPackages(ctx context.Context, destination, bastion string) (PythonInventory, error) {
	output, err := s.runBounded(ctx, destination, bastion, pythonInventoryCommand, "", 64<<10)
	if err != nil {
		return PythonInventory{}, err
	}
	var inventory PythonInventory
	if !decodeDockerRecord(output, &inventory) || inventory.Packages == nil || len(inventory.Packages) > 200 {
		return PythonInventory{}, errors.New("Python package metadata could not be validated")
	}
	for _, row := range inventory.Packages {
		if !pythonName.MatchString(row.Name) || !pythonVersion.MatchString(row.Version) ||
			(row.Scope != "local" && row.Scope != "user" && row.Scope != "pipx") {
			return PythonInventory{}, errors.New("Python package metadata could not be validated")
		}
	}
	return inventory, nil
}
