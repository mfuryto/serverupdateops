package discovery

import (
	"errors"
	"strings"
	"testing"
)

func TestSimulationScope(t *testing.T) {
	upgrade := APTRemoteUpgrade{Selector: "fixture:amd64", Architecture: "amd64", Installed: "1.0", Candidate: "2.0"}
	const output = "serverupdateops-apt-simulation-v1\nReading package lists...\n" +
		"1 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.\n" +
		"Inst fixture [1.0] (2.0 Debian-Security:bookworm-security [amd64])\n" +
		"Conf fixture (2.0 Debian-Security:bookworm-security [amd64])\n"
	if err := validateSimulation(upgrade, output); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		output + "Remv dependency [1.0]\n",
		output + "Inst dependency (2.0 Debian-Security:bookworm-security [amd64])\n",
		output + "Conf fixture (2.0 Debian-Security:bookworm-security [amd64])\n",
		strings.Replace(output, "0 newly installed", "1 newly installed", 1),
		strings.Replace(output, "Inst fixture [1.0]", "Inst fixture [1.1]", 1),
		strings.Replace(output, "(2.0 Debian", "(2.1 Debian", 1),
		strings.Replace(output, "[amd64])", "[i386])", 1),
		output[:strings.Index(output, "Conf")],
	} {
		if err := validateSimulation(upgrade, invalid); !errors.Is(err, ErrSimulationScope) {
			t.Fatalf("accepted inexact or expanded simulation: %q", invalid)
		}
	}
}
