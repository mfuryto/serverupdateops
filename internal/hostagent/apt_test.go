package hostagent

import (
	"strings"
	"testing"
)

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
