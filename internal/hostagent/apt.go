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

	"github.com/mfuryto/serverupdateops/internal/agentwire"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/intelligence"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

var systemEnv = []string{
	"HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C",
	"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l",
}

type aptChange struct {
	Package      string `json:"package"`
	Before       string `json:"before"`
	After        string `json:"after"`
	Architecture string `json:"architecture"`
}

type aptResult struct {
	State           string          `json:"state"`
	Packages        []aptChange     `json:"packages,omitempty"`
	ServiceCheck    string          `json:"service_check,omitempty"`
	Skipped         []aptSkipped    `json:"skipped,omitempty"`
	OverridePhasing bool            `json:"override_phasing,omitempty"`
	Scope           *aptScopeReview `json:"scope,omitempty"`
}

type aptScopeReview struct {
	Selected        []agentwire.APTSelection `json:"selected"`
	Additional      []agentwire.APTSelection `json:"additional,omitempty"`
	NewDependencies []agentwire.APTSelection `json:"new_dependencies,omitempty"`
	PlanChanged     bool                     `json:"plan_changed,omitempty"`
}

type aptSkipped struct {
	agentwire.APTSelection
	Reason string `json:"reason"`
}

// APT appends bracketed ShortBreaks notes while unpacking packages in
// order. Require well-formed install and configure rows independently.
const aptSimulationVersion = ` \(([^ ]+) .*\[([a-z0-9][a-z0-9-]{0,31})\]\)(?: \[[a-z0-9+._: -]*\])*$`

var installedChange = regexp.MustCompile(`^Inst ([^ ]+)(?: \[([^ ]+)\])?` + aptSimulationVersion)
var configuredChange = regexp.MustCompile(`^Conf ([^ ]+)` + aptSimulationVersion)
var upgradeCounts = regexp.MustCompile(`^([0-9]+) upgraded, ([0-9]+) newly installed, 0 to remove and [0-9]+ not upgraded\.$`)
var aptArchitecture = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var aptScope = errors.New("APT simulation includes an unapproved package change or a change that could not be verified")

func readAPTPlan(output string) ([]aptChange, error) {
	return readAPTChanges(output, false, agentwire.LegacyMaxAPTSelections)
}

func readExactAPTPlan(output string, selected bool) ([]aptChange, error) {
	if !selected {
		return readAPTPlan(output)
	}
	return readAPTChanges(output, true, 0)
}

func readAPTChanges(output string, allowNew bool, limit int) ([]aptChange, error) {
	changes := make(map[string]aptChange)
	configured := make(map[string]bool)
	count, newCount := -1, 0
	added := 0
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
			newCount, err = strconv.Atoi(summary[2])
			if err != nil || (newCount != 0 && !allowNew) || (limit > 0 && (count > limit || newCount > limit)) {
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
			if match == nil || discovery.ValidatePackage(match[1]) != nil || changes[match[1]].Package != "" ||
				!intelligence.ValidVersion(match[3]) {
				return nil, aptScope
			}
			if match[2] == "" {
				if !allowNew {
					return nil, aptScope
				}
				added++
			} else if !intelligence.ValidVersion(match[2]) || intelligence.CompareVersions(match[3], match[2]) <= 0 {
				return nil, aptScope
			}
			changes[match[1]] = aptChange{match[1], match[2], match[3], match[4]}
		case "Conf":
			match := configuredChange.FindStringSubmatch(line)
			if match == nil || configured[match[1]] || changes[match[1]].After != match[2] ||
				changes[match[1]].Architecture != match[3] {
				return nil, aptScope
			}
			configured[match[1]] = true
		}
	}
	if count != len(changes)-added || newCount != added || len(changes) != len(configured) || (limit > 0 && len(changes) > limit) {
		return nil, aptScope
	}
	result := make([]aptChange, 0, len(changes))
	for _, change := range changes {
		result = append(result, change)
	}
	slices.SortFunc(result, func(a, b aptChange) int { return strings.Compare(a.Package, b.Package) })
	return result, nil
}

const includePhasedUpdates = "APT::Get::Always-Include-Phased-Updates=true"

func runAPTWorkflow(ctx context.Context, upgrade bool, selected []agentwire.APTSelection, overridePhasing bool, review *agentwire.APTGroup, report func(agentwire.APTStage)) (aptResult, error) {
	flags := []string{"-o", "APT::Get::AllowUnauthenticated=false", "-o", "Acquire::AllowInsecureRepositories=false",
		"-o", "Acquire::AllowDowngradeToInsecureRepositories=false", "-o", "DPkg::Lock::Timeout=30",
		"-o", "APT::Ignore-Hold=false", "-o", "APT::Get::allow-change-held-packages=false",
		"-o", "APT::Get::allow-downgrades=false"}
	apt := func(args ...string) (string, error) {
		return commandOutput(ctx, "/usr/bin/apt-get", append(append([]string(nil), flags...), args...)...)
	}
	report(agentwire.APTRefreshing)
	if _, err := apt("-o", "APT::Update::Error-Mode=any", "update"); err != nil {
		return aptResult{}, errors.New("APT could not refresh all package sources. Check the server's configured repositories and connectivity")
	}
	if !upgrade {
		return aptResult{State: "refreshed"}, nil
	}
	report(agentwire.APTChecking)
	if output, err := commandOutput(ctx, "/usr/bin/dpkg", "--audit"); err != nil || strings.TrimSpace(output) != "" {
		return aptResult{}, errors.New("APT upgrade blocked by the existing dpkg state")
	}
	var plan []aptChange
	var skipped []aptSkipped
	if selected == nil {
		output, err := apt("--simulate", "--no-remove", "upgrade")
		if err != nil {
			return aptResult{}, errors.New("APT could not simulate the upgrade")
		}
		plan, err = readAPTPlan(output)
		if err != nil {
			return aptResult{}, err
		}
	} else {
		var err error
		plan, skipped, err = selectAPTPlan(ctx, apt, selected, overridePhasing)
		if err != nil {
			return aptResult{}, err
		}
	}
	if review != nil && review.Reviewed && len(skipped) != 0 {
		return aptResult{State: "blocked_scope", Skipped: skipped, OverridePhasing: overridePhasing,
			Scope: &aptScopeReview{Selected: aptPlanSelections(plan), PlanChanged: true}}, errors.New("One or more approved packages are no longer eligible. Check available updates and review the selection again")
	}
	if len(plan) == 0 {
		return aptResult{State: "current", Skipped: skipped, OverridePhasing: overridePhasing}, nil
	}
	args := []string{"--no-remove", "-o", "Dpkg::Options::=--force-confold"}
	if overridePhasing {
		args = append(args, "-o", includePhasedUpdates)
	}
	if selected == nil {
		args = append(args, "--only-upgrade")
	} else {
		args = append(args, "--no-install-recommends")
	}
	args = append(args, "install", "--")
	for _, change := range plan {
		args = append(args, change.Package+"="+change.After)
	}
	last, err := apt(append([]string{"--simulate"}, args...)...)
	if err != nil {
		return aptResult{}, errors.New("APT could not simulate the exact candidate versions")
	}
	checked, err := readExactAPTPlan(last, selected != nil)
	if err != nil {
		return aptResult{}, fmt.Errorf("APT stopped before installation while checking the exact package versions: %w", err)
	}
	scope := reviewAPTChanges(plan, checked, review)
	if scope != nil {
		if selected == nil {
			return aptResult{}, aptScope
		}
		message := "APT requires additional upgrades to installed packages. Review the required updates before retrying"
		if review != nil {
			message = "Review the package updates and dependencies required by APT before installing"
		}
		if scope.PlanChanged {
			message = "The approved package versions or installed baseline changed during simulation. Check available updates and review the selection"
		}
		return aptResult{State: "blocked_scope", Skipped: skipped, OverridePhasing: overridePhasing, Scope: scope}, errors.New(message)
	}
	for _, pkg := range selected {
		if pkg.ArchiveSHA256 == "" {
			continue
		}
		change, installing := findAPTSelection(checked, pkg)
		if !installing {
			continue
		}
		selector := pkg.Package
		if pkg.Architecture != "all" {
			selector += ":" + pkg.Architecture
		}
		archive, err := discovery.LocalAgentDocker().APTCandidate(ctx, "", "", selector, change.After, pkg.Architecture)
		if err != nil || archive.SHA256 != pkg.ArchiveSHA256 {
			return aptResult{}, errors.New("The reviewed APT archive could not be verified after refreshing package lists. Check the fix again")
		}
	}
	before, beforeErr := commandOutput(ctx, "/usr/bin/systemctl", "--failed", "--plain", "--no-legend", "--no-pager")
	report(agentwire.APTInstalling)
	if _, err := apt(append([]string{"-y"}, args...)...); err != nil {
		return aptResult{}, errors.New("APT did not complete. Inspect dpkg and the server's APT history before retrying")
	}
	report(agentwire.APTVerifying)
	if err := verifyInstalledAPTChanges(ctx, checked); err != nil {
		return aptResult{}, err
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
	return aptResult{State: state, Packages: checked, ServiceCheck: check, Skipped: skipped, OverridePhasing: overridePhasing}, nil
}

func verifyInstalledAPTChanges(ctx context.Context, checked []aptChange) error {
	args := []string{"-W", `-f=${Package}\t${Architecture}\t${Status}\t${Version}\n`, "--"}
	for _, change := range checked {
		key := aptChangeKey(change)
		args = append(args, key[0]+":"+key[1])
	}
	output, err := commandOutput(ctx, "/usr/bin/dpkg-query", args...)
	if err != nil {
		return errors.New("APT completed but the installed package versions could not be read")
	}
	return checkInstalledAPTChanges(output, checked)
}

func checkInstalledAPTChanges(output string, checked []aptChange) error {
	installed := make(map[[2]string]string, len(checked))
	for line := range strings.SplitSeq(strings.TrimSuffix(output, "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 4 || fields[2] != "install ok installed" {
			return errors.New("APT completed but dpkg did not confirm an installed package")
		}
		key := [2]string{fields[0], fields[1]}
		if _, duplicate := installed[key]; duplicate {
			return errors.New("APT completed but dpkg returned duplicate package evidence")
		}
		installed[key] = fields[3]
	}
	if len(installed) != len(checked) {
		return errors.New("APT completed but dpkg reported a different set of packages")
	}
	for _, change := range checked {
		if installed[aptChangeKey(change)] != change.After {
			return fmt.Errorf("Installed version could not be verified for %s", change.Package)
		}
	}
	return nil
}

func validSelection(selected []agentwire.APTSelection) bool {
	if len(selected) < 1 {
		return false
	}
	seen := map[[2]string]bool{}
	for _, entry := range selected {
		key := [2]string{entry.Package, entry.Architecture}
		if strings.Contains(entry.Package, ":") || discovery.ValidatePackage(entry.Package) != nil ||
			!aptArchitecture.MatchString(entry.Architecture) || !intelligence.ValidVersion(entry.Candidate) || seen[key] ||
			(entry.ArchiveSHA256 != "" && !rolloutwire.ValidDigest(entry.ArchiveSHA256)) {
			return false
		}
		seen[key] = true
	}
	return true
}

func selectAPTPlan(ctx context.Context, apt func(...string) (string, error), selected []agentwire.APTSelection, overridePhasing bool) ([]aptChange, []aptSkipped, error) {
	simulation := []string{"--simulate", "--with-new-pkgs", "--no-install-recommends", "--no-remove", "upgrade"}
	if overridePhasing {
		simulation = append([]string{"-o", includePhasedUpdates}, simulation...)
	}
	output, err := apt(simulation...)
	if err != nil {
		return nil, nil, errors.New("APT could not simulate eligible upgrades with new dependencies")
	}
	available, err := readAPTChanges(output, true, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("APT stopped before installation while checking upgrade eligibility: %w", err)
	}
	holdOutput, err := commandOutput(ctx, "/usr/bin/apt-mark", "showhold")
	if err != nil {
		return nil, nil, errors.New("APT could not verify held packages")
	}
	held := strings.Fields(holdOutput)
	planned := make([]aptChange, 0, len(selected))
	var skipped []aptSkipped
	eligible := installedAPTChangeIndex(available)
	for _, pkg := range selected {
		part, found := eligible[[2]string{pkg.Package, pkg.Architecture}]
		switch {
		case slices.Contains(held, pkg.Package) || slices.Contains(held, pkg.Package+":"+pkg.Architecture):
			skipped = append(skipped, aptSkipped{pkg, "held"})
		case found && part.After == pkg.Candidate:
			planned = append(planned, part)
		case found:
			skipped = append(skipped, aptSkipped{pkg, "candidate_changed"})
		default:
			skipped = append(skipped, aptSkipped{pkg, "not_selected"})
		}
	}
	if !overridePhasing && slices.ContainsFunc(skipped, func(entry aptSkipped) bool { return entry.Reason == "not_selected" }) {
		// Without explicit approval, the additional simulation is only diagnostic.
		output, err := apt(append([]string{"-o", includePhasedUpdates}, simulation...)...)
		if err == nil {
			if phased, err := readAPTChanges(output, true, 0); err == nil {
				phasedUpdates := installedAPTChangeIndex(phased)
				for i, entry := range skipped {
					if change, found := phasedUpdates[[2]string{entry.Package, entry.Architecture}]; entry.Reason == "not_selected" && found && change.After == entry.Candidate {
						skipped[i].Reason = "phased"
					}
				}
			}
		}
	}
	slices.SortFunc(planned, func(a, b aptChange) int { return strings.Compare(a.Package, b.Package) })
	return planned, skipped, nil
}

func installedAPTChangeIndex(changes []aptChange) map[[2]string]aptChange {
	index := make(map[[2]string]aptChange, len(changes))
	for _, change := range changes {
		if change.Before != "" {
			index[aptChangeKey(change)] = change
		}
	}
	return index
}

func findAPTSelection(changes []aptChange, pkg agentwire.APTSelection) (aptChange, bool) {
	for _, change := range changes {
		name, _, _ := strings.Cut(change.Package, ":")
		if change.Before != "" && name == pkg.Package && change.Architecture == pkg.Architecture {
			return change, true
		}
	}
	return aptChange{}, false
}

func aptChangeKey(change aptChange) [2]string {
	name := strings.TrimSuffix(change.Package, ":"+change.Architecture)
	return [2]string{name, change.Architecture}
}

func aptPlanSelections(plan []aptChange) []agentwire.APTSelection {
	selections := make([]agentwire.APTSelection, 0, len(plan))
	for _, change := range plan {
		selections = append(selections, aptPlanSelection(change))
	}
	return selections
}

func aptPlanSelection(change aptChange) agentwire.APTSelection {
	return agentwire.APTSelection{Package: aptChangeKey(change)[0], Architecture: change.Architecture, Candidate: change.After}
}

func reviewAPTChanges(plan, checked []aptChange, review *agentwire.APTGroup) *aptScopeReview {
	additional, changed := aptPlanDrift(plan, checked)
	additionalSelections := aptPlanSelections(additional)
	var dependencies []agentwire.APTSelection
	dependencyReview := len(additional) != 0
	if review != nil {
		for _, change := range checked {
			if change.Before == "" {
				dependencies = append(dependencies, aptPlanSelection(change))
			}
		}
		// The wire order is the order in the reviewed simulation.
		dependencyReview = !slices.Equal(additionalSelections, review.Additional) ||
			!slices.Equal(dependencies, review.NewDependencies)
	}
	if !changed && !dependencyReview {
		return nil
	}
	return &aptScopeReview{Selected: aptPlanSelections(plan), Additional: additionalSelections,
		NewDependencies: dependencies, PlanChanged: changed}
}

func aptPlanDrift(plan, checked []aptChange) (additional []aptChange, changed bool) {
	approved := make(map[[2]string]aptChange, len(plan))
	for _, change := range plan {
		approved[aptChangeKey(change)] = change
	}
	changed = len(approved) != len(plan)
	seen := make(map[[2]string]bool, len(checked))
	for _, change := range checked {
		key := aptChangeKey(change)
		if seen[key] {
			changed = true
		}
		seen[key] = true
		if change.Before == "" {
			continue
		}
		original, accepted := approved[key]
		if !accepted {
			additional = append(additional, change)
			continue
		}
		changed = changed || original.Before != change.Before || original.After != change.After
		delete(approved, key)
	}
	return additional, changed || len(approved) > 0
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
	if b.Len()+len(data) > agentwire.MaxMessage {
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
