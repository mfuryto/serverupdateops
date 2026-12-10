package hostagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
)

var systemEnv = []string{
	"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C",
	"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l",
}

type aptChange struct {
	Package string `json:"package"`
	Before  string `json:"before"`
	After   string `json:"after"`
}

type aptResult struct {
	State        string      `json:"state"`
	Packages     []aptChange `json:"packages,omitempty"`
	ServiceCheck string      `json:"service_check,omitempty"`
}

var installedChange = regexp.MustCompile(`^Inst ([^ ]+) \[([^ ]+)\] \(([^ ]+) .+\)$`)
var upgradeCounts = regexp.MustCompile(`^([0-9]+) upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded\.$`)
var aptScope = errors.New("APT simulation contains a removal, new package, or a change that could not be verified")

func readAPTPlan(output string) ([]aptChange, error) {
	changes := make(map[string]aptChange)
	configured := make(map[string]bool)
	count := -1
	for line := range strings.SplitSeq(output, "\n") {
		if summary := upgradeCounts.FindStringSubmatch(line); summary != nil {
			if count != -1 {
				return nil, aptScope
			}
			var err error
			count, err = strconv.Atoi(summary[1])
			if err != nil {
				return nil, aptScope
			}
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "Remv", "Purg":
			return nil, aptScope
		case "Inst":
			match := installedChange.FindStringSubmatch(line)
			if match == nil || discovery.ValidatePackage(match[1]) != nil ||
				!intelligence.ValidVersion(match[2]) || !intelligence.ValidVersion(match[3]) ||
				intelligence.CompareVersions(match[3], match[2]) <= 0 || changes[match[1]].Package != "" {
				return nil, aptScope
			}
			changes[match[1]] = aptChange{match[1], match[2], match[3]}
		case "Conf":
			if len(fields) < 3 || configured[fields[1]] || "("+changes[fields[1]].After != fields[2] {
				return nil, aptScope
			}
			configured[fields[1]] = true
		}
	}
	if len(changes) != count || len(changes) != len(configured) || len(changes) > 256 {
		return nil, aptScope
	}
	result := make([]aptChange, 0, len(changes))
	for _, change := range changes {
		result = append(result, change)
	}
	slices.SortFunc(result, func(a, b aptChange) int { return strings.Compare(a.Package, b.Package) })
	return result, nil
}

func runAPT(ctx context.Context, upgrade bool) (aptResult, error) {
	flags := []string{"-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::AllowInsecureRepositories=false",
		"-o", "Acquire::AllowDowngradeToInsecureRepositories=false", "-o", "DPkg::Lock::Timeout=30"}
	apt := func(args ...string) (string, error) {
		return commandOutput(ctx, "/usr/bin/apt-get", append(append([]string(nil), flags...), args...)...)
	}
	if _, err := apt("-o", "APT::Update::Error-Mode=any", "update"); err != nil {
		return aptResult{}, errors.New("APT could not refresh all package sources. Check the server's configured repositories and connectivity")
	}
	if !upgrade {
		return aptResult{State: "refreshed"}, nil
	}
	if output, err := commandOutput(ctx, "/usr/bin/dpkg", "--audit"); err != nil || strings.TrimSpace(output) != "" {
		return aptResult{}, errors.New("APT upgrade blocked by the existing dpkg state")
	}
	output, err := apt("--simulate", "--no-remove", "upgrade")
	if err != nil {
		return aptResult{}, errors.New("APT could not simulate the upgrade")
	}
	plan, err := readAPTPlan(output)
	if err != nil {
		return aptResult{}, err
	}
	if len(plan) == 0 {
		return aptResult{State: "current"}, nil
	}
	args := []string{"--no-remove", "--only-upgrade", "-o", "Dpkg::Options::=--force-confold", "install", "--"}
	for _, change := range plan {
		args = append(args, change.Package+"="+change.After)
	}
	last, err := apt(append([]string{"--simulate"}, args...)...)
	if err != nil {
		return aptResult{}, errors.New("APT could not simulate the exact candidate versions")
	}
	checked, err := readAPTPlan(last)
	if err != nil || !slices.Equal(plan, checked) {
		return aptResult{}, aptScope
	}
	before, beforeErr := commandOutput(ctx, "/usr/bin/systemctl", "--failed", "--plain", "--no-legend", "--no-pager")
	if _, err := apt(append([]string{"-y"}, args...)...); err != nil {
		return aptResult{}, errors.New("APT did not complete. Inspect dpkg and the server's APT history before retrying")
	}
	for _, change := range plan {
		output, err := commandOutput(ctx, "/usr/bin/dpkg-query", "-W", "-f=${Status}\t${Version}", "--", change.Package)
		if err != nil || output != "install ok installed\t"+change.After {
			return aptResult{}, fmt.Errorf("Installed version could not be verified for %s", change.Package)
		}
	}
	if output, err := commandOutput(ctx, "/usr/bin/dpkg", "--audit"); err != nil || strings.TrimSpace(output) != "" {
		return aptResult{}, errors.New("The packages were applied but the post-update dpkg audit was not clean")
	}
	after, afterErr := commandOutput(ctx, "/usr/bin/systemctl", "--failed", "--plain", "--no-legend", "--no-pager")
	check := "unavailable"
	if beforeErr == nil && afterErr == nil {
		check = "no_new_failed_units"
		previous := failedUnits(before)
		for unit := range failedUnits(after) {
			if !previous[unit] {
				check = "new_failed_units"
				break
			}
		}
	}
	state := "verified"
	if check == "new_failed_units" {
		state = "packages_verified_with_new_failed_services"
	}
	return aptResult{State: state, Packages: plan, ServiceCheck: check}, nil
}

func failedUnits(output string) map[string]bool {
	units := map[string]bool{}
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			units[fields[0]] = true
		}
	}
	return units
}

type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(data []byte) (int, error) {
	if b.Len()+len(data) > 2<<20 {
		return 0, errors.New("command output exceeds limit")
	}
	return b.Buffer.Write(data)
}

func commandOutput(ctx context.Context, binary string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = systemEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var output boundedOutput
	cmd.Stdout = &output
	err := cmd.Run()
	return output.String(), err
}
