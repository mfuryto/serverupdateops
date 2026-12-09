package discovery

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

// The selected package and version arrive as separate data lines over SSH.
// Simulation is the only native APT operation exposed here.
const aptSimulationCommand = `PATH=/usr/bin:/bin
export PATH LC_ALL=C
unset APT_CONFIG
[ "$(id -u)" -gt 0 ] || exit 1
IFS= read -r selector || exit 1
IFS= read -r version || exit 1
case "$selector" in ''|-*|*[!a-z0-9.+:-]*) exit 1;; esac
case "$version" in ''|[!0-9]*|*[!A-Za-z0-9.+:~_-]*) exit 1;; esac
printf 'serverupdateops-apt-simulation-v1\n'
exec apt-get --simulate --no-remove --only-upgrade --no-download \
  -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= \
  install -- "$selector=$version"`

var (
	ErrSimulationScope = errors.New("APT simulation did not confirm exactly the requested upgrade")
	simulationCounts   = regexp.MustCompile(`^1 upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded\.$`)
)

type APTRemoteUpgrade struct {
	Selector     string
	Architecture string
	Installed    string
	Candidate    string
}

func (s SSH) SimulateAPTUpgrade(ctx context.Context, destination, bastion string, upgrade APTRemoteUpgrade) error {
	if ValidatePackage(upgrade.Selector) != nil || !strings.Contains(upgrade.Selector, ":") ||
		!architectureName.MatchString(upgrade.Architecture) || !debianVersion.MatchString(upgrade.Installed) ||
		!debianVersion.MatchString(upgrade.Candidate) || upgrade.Installed == upgrade.Candidate {
		return ErrSimulationScope
	}
	output, err := s.run(ctx, destination, bastion, aptSimulationCommand, upgrade.Selector+"\n"+upgrade.Candidate+"\n")
	if err != nil {
		return err
	}
	return validateSimulation(upgrade, output)
}

func validateSimulation(upgrade APTRemoteUpgrade, output string) error {
	body, ok := strings.CutPrefix(output, "serverupdateops-apt-simulation-v1\n")
	if !ok {
		return ErrSimulationScope
	}
	name, _, _ := strings.Cut(upgrade.Selector, ":")
	before := "[" + upgrade.Installed + "]"
	arch := "[" + upgrade.Architecture + "])"
	counts, unpack, configure := false, false, false
	for line := range strings.SplitSeq(body, "\n") {
		if simulationCounts.MatchString(line) {
			if counts {
				return ErrSimulationScope
			}
			counts = true
		}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "Inst", "Conf", "Remv", "Purg":
			if len(parts) < 4 || (parts[1] != name && parts[1] != upgrade.Selector) || parts[len(parts)-1] != arch {
				return ErrSimulationScope
			}
			switch {
			case parts[0] == "Inst" && !unpack && !configure && parts[2] == before && parts[3] == "("+upgrade.Candidate:
				unpack = true
			case parts[0] == "Conf" && unpack && !configure && parts[2] == "("+upgrade.Candidate:
				configure = true
			default:
				return ErrSimulationScope
			}
		}
	}
	if !counts || !unpack || !configure {
		return ErrSimulationScope
	}
	return nil
}
