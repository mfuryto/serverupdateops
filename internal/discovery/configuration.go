package discovery

import (
	"context"
	"errors"
	"strings"
)

// The probe reads one line from each fixed kernel path as the registered
// unprivileged SSH account. It emits only a recognized value or a status.
const linuxBaselineCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
[ "$(id -u)" -gt 0 ] || exit 1
set -e
probe() {
    key=$1
    file=$2
    if diagnostic=$(stat -- "$file" 2>&1); then
        if [ ! -r "$file" ]; then
            value=permission_denied
        elif IFS= read -r value <"$file"; then
            case "$value" in 0|1) ;; *) value=unavailable;; esac
        else
            value=unavailable
        fi
    else
        case "$diagnostic" in
            *"No such file or directory"*) value=missing;;
            *"Permission denied"*|*"Operation not permitted"*) value=permission_denied;;
            *) value=unavailable;;
        esac
    fi
    printf '%s\t%s\n' "$key" "$value"
}
printf 'serverupdateops-linux-baseline-v1\n'
probe fs.protected_hardlinks /proc/sys/fs/protected_hardlinks
probe fs.protected_symlinks /proc/sys/fs/protected_symlinks
probe kernel.dmesg_restrict /proc/sys/kernel/dmesg_restrict
printf 'end\n'`

var ErrConfigurationEvidence = errors.New("invalid or incomplete configuration evidence")

type LinuxBaseline struct {
	ProtectedHardlinks string
	ProtectedSymlinks  string
	DmesgRestrict      string
}

func (s SSH) InspectLinuxBaseline(ctx context.Context, destination, bastion string) (LinuxBaseline, error) {
	output, err := s.run(ctx, destination, bastion, linuxBaselineCommand, "")
	if err != nil {
		return LinuxBaseline{}, err
	}
	return parseLinuxBaseline(output)
}

func parseLinuxBaseline(output string) (LinuxBaseline, error) {
	lines := strings.Split(output, "\n")
	if len(lines) != 6 || lines[0] != "serverupdateops-linux-baseline-v1" || lines[4] != "end" || lines[5] != "" {
		return LinuxBaseline{}, ErrConfigurationEvidence
	}
	var result LinuxBaseline
	for i, check := range []struct {
		name  string
		value *string
	}{
		{"fs.protected_hardlinks", &result.ProtectedHardlinks},
		{"fs.protected_symlinks", &result.ProtectedSymlinks},
		{"kernel.dmesg_restrict", &result.DmesgRestrict},
	} {
		value, ok := strings.CutPrefix(lines[i+1], check.name+"\t")
		if !ok {
			return LinuxBaseline{}, ErrConfigurationEvidence
		}
		switch value {
		case "0", "1", "missing", "permission_denied", "unavailable":
			*check.value = value
		default:
			return LinuxBaseline{}, ErrConfigurationEvidence
		}
	}
	return result, nil
}
