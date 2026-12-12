package hostagent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
)

func matchesAPTPlan(plan, checked []aptChange) bool {
	additional, changed := aptPlanDrift(plan, checked)
	return !changed && len(additional) == 0
}

func TestAPTPlanRejectsUnsupportedChanges(t *testing.T) {
	good := "1 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\n" +
		"Inst example:amd64 [1.0] (2.0 Debian [amd64])\nConf example:amd64 (2.0 Debian [amd64])\n"
	result, err := readAPTPlan(good)
	if err != nil || len(result) != 1 || result[0] != (aptChange{"example:amd64", "1.0", "2.0", "amd64"}) {
		t.Fatalf("expected exact candidate: %+v (%v)", result, err)
	}
	for _, change := range []string{
		good + "Remv extra [1.0]\n",
		strings.ReplaceAll(good, "example:amd64 [1.0]", "example:amd64"),
		strings.ReplaceAll(good, "Conf example:amd64 (2.0", "Conf another (2.0"),
		strings.ReplaceAll(good, "1 upgraded", "2 upgraded"),
		"",
	} {
		if _, err := readAPTPlan(change); err == nil {
			t.Errorf("accepted %q", change)
		}
	}
}

func TestLargeSelectedAPTPlanPreservesExactScope(t *testing.T) {
	const count = 1700
	selection := make([]agentwire.APTSelection, count)
	approved := make([]aptChange, count)
	var rows strings.Builder
	var installed strings.Builder
	for i := range selection {
		pkg := fmt.Sprintf("fixture-%03d", i)
		selection[i] = agentwire.APTSelection{Package: pkg, Architecture: "arm64", Candidate: "2.0"}
		approved[i] = aptChange{pkg, "1.0", "2.0", "arm64"}
		fmt.Fprintf(&rows, "Inst %s [1.0] (2.0 Debian [arm64])\nConf %s (2.0 Debian [arm64])\n", pkg, pkg)
		fmt.Fprintf(&installed, "%s\tarm64\tinstall ok installed\t2.0\n", pkg)
	}
	if !validSelection(selection) {
		t.Fatalf("the complete selection of %d package updates was rejected", count)
	}
	const dependency = "Inst fixture-dependency (1.0 Debian [all])\nConf fixture-dependency (1.0 Debian [all])\n"
	output := fmt.Sprintf("%d upgraded, 1 newly installed, 0 to remove and 2 not upgraded.\n%s%s", count, rows.String(), dependency)
	changes, err := readExactAPTPlan(output, true)
	if err != nil || len(changes) != count+1 || !matchesAPTPlan(approved, changes) {
		t.Fatalf("large exact selection and required dependency were rejected: %d changes (%v)", len(changes), err)
	}
	if matchesAPTPlan(approved[:count-1], changes) {
		t.Fatal("accepted an unselected installed package in a large plan")
	}
	if _, err := readExactAPTPlan(output+"Remv another [1.0]\n", true); err == nil {
		t.Fatal("accepted a package removal in a large plan")
	}
	installed.WriteString("fixture-dependency\tall\tinstall ok installed\t1.0\n")
	if err := checkInstalledAPTChanges(installed.String(), changes); err != nil {
		t.Fatalf("could not verify the combined version query: %v", err)
	}
	if err := checkInstalledAPTChanges(strings.Replace(installed.String(), "fixture-000\tarm64", "fixture-000\tarmhf", 1), changes); err == nil {
		t.Fatal("accepted a package on a different architecture")
	}
}

func TestAPTPlanDriftIdentifiesRequiredUpgrades(t *testing.T) {
	reviewed := []aptChange{{"fixture-app", "1.0", "2.0", "arm64"}}
	exact := []aptChange{
		{"fixture-app:arm64", "1.0", "2.0", "arm64"},
		{"fixture-lib:arm64", "3.0", "4.0", "arm64"},
		{"new-dependency", "", "1.0", "all"},
	}
	additional, changed := aptPlanDrift(reviewed, exact)
	if changed || len(additional) != 1 || additional[0] != exact[1] {
		t.Fatalf("expected only the other installed upgrade, got %+v (plan changed %t)", additional, changed)
	}
	if got := aptPlanSelections(additional)[0]; got != (agentwire.APTSelection{Package: "fixture-lib", Architecture: "arm64", Candidate: "4.0"}) {
		t.Fatalf("wrong extra upgrade identity: %+v", got)
	}
	exact[0].After = "2.1"
	if _, changed := aptPlanDrift(reviewed, exact); !changed {
		t.Fatal("failed to detect an unapproved version change")
	}
}

func TestSelectedAPTPlanAllowsNewDependenciesOnly(t *testing.T) {
	const output = "1 upgraded, 1 newly installed, 0 to remove and 4 not upgraded.\n" +
		"Inst dependency (1.0 Debian [all])\nConf dependency (1.0 Debian [all])\n" +
		"Inst example [1.0] (2.0 Debian [amd64])\nConf example (2.0 Debian [amd64])\n"
	approved := []aptChange{{"example", "1.0", "2.0", "amd64"}}
	changes, err := readAPTChanges(output, true, 256)
	if err != nil || len(changes) != 2 || !matchesAPTPlan(approved, changes) {
		t.Fatalf("expected selected upgrade and required new dependency: %+v (%v)", changes, err)
	}
	changes[0].Before = "0.9"
	if matchesAPTPlan(approved, changes) {
		t.Fatal("accepted an additional installed package upgrade")
	}
	if _, err := readAPTChanges(output+"Remv other [1.0]\n", true, 256); err == nil {
		t.Fatal("accepted package removal")
	}
}

func TestAPTPlanAcceptsIntermediateDependencyNotes(t *testing.T) {
	const output = "2 upgraded, 0 newly installed, 0 to remove and 50 not upgraded.\n" +
		"Inst fixture-lib [1.0] (2.0 Ubuntu:22.04/jammy-updates [amd64]) [fixture-app:amd64 ]\n" +
		"Inst fixture-app [1.0] (2.0 Ubuntu:22.04/jammy-updates [amd64])\n" +
		"Conf fixture-lib (2.0 Ubuntu:22.04/jammy-updates [amd64]) [fixture-app:amd64 ]\n" +
		"Conf fixture-app (2.0 Ubuntu:22.04/jammy-updates [amd64])\n"
	changes, err := readAPTChanges(output, true, 256)
	if err != nil || len(changes) != 2 {
		t.Fatalf("APT dependency notes hid a complete plan: %+v (%v)", changes, err)
	}
	for _, invalid := range []string{
		strings.Replace(output, "Conf fixture-app (2.0 Ubuntu:22.04/jammy-updates [amd64])", "Conf fixture-app broken", 1),
		strings.Replace(output, "Conf fixture-app (2.0", "Conf fixture-app (3.0", 1),
		strings.Replace(output, "Conf fixture-app (2.0 Ubuntu:22.04/jammy-updates [amd64])",
			"Conf fixture-app (2.0 Ubuntu:22.04/jammy-updates [arm64])", 1),
	} {
		if _, err := readAPTChanges(invalid, true, 256); err == nil {
			t.Fatalf("accepted an unverifiable configuration: %s", invalid)
		}
	}
	if matchesAPTPlan(changes[:1], changes) {
		t.Fatal("accepted an unselected installed upgrade")
	}
}

func TestAPTDependencyReviewRequiresUnchangedGroup(t *testing.T) {
	original := aptChange{"fixture-app", "1.0", "2.0", "amd64"}
	extra := aptChange{"fixture-lib", "1.0", "2.0", "amd64"}
	dependency := aptChange{"fixture-new", "", "1.0", "all"}
	plan := []aptChange{original}
	checked := []aptChange{original, extra, dependency}
	initial := reviewAPTChanges(plan, checked, &agentwire.APTGroup{})
	if initial == nil || initial.PlanChanged || len(initial.Additional) != 1 || len(initial.NewDependencies) != 1 ||
		initial.Additional[0] != aptPlanSelection(extra) || initial.NewDependencies[0] != aptPlanSelection(dependency) {
		t.Fatalf("missing exact dependency review: %+v", initial)
	}
	approved := agentwire.APTGroup{Selected: initial.Selected, Additional: initial.Additional, NewDependencies: initial.NewDependencies, Reviewed: true}
	if review := reviewAPTChanges(plan, checked, &approved); review != nil {
		t.Fatalf("identical simulated changes asked for review again: %+v", review)
	}
	extra.After = "2.1"
	for _, changes := range [][]aptChange{
		{original},
		{original, extra, dependency},
		{original, dependency},
	} {
		if review := reviewAPTChanges(plan, changes, &approved); review == nil {
			t.Fatalf("dependency drift was accepted: %+v", changes)
		}
	}
}
