package discovery

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPythonInventoryReadsMetadataWithoutImportingPackages(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("requires the system Python interpreter")
	}
	root := t.TempDir()
	local := filepath.Join(root, "lib", "python3.11", "site-packages")
	user := filepath.Join(root, ".local", "lib", "python3.11", "site-packages")
	for path, contents := range map[string]string{
		filepath.Join(local, "fixture_package-1.2.dist-info", "METADATA"): "Name: fixture-package\nVersion: 1.2\n\n",
		filepath.Join(user, "bad-1.dist-info", "METADATA"):                "Name: <script>\nVersion: 1\n\n",
		filepath.Join(local, "startup.pth"):                               "import sys; sys.exit(25)\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	command := strings.Replace(pythonInventoryCommand, "os.path.expanduser(\"~\")", strconv.Quote(root), 1)
	command = strings.Replace(command, `"/usr/local/lib/python*/*-packages"`, strconv.Quote(filepath.Join(root, "lib", "python*", "*-packages")), 1)
	if os.Geteuid() == 0 {
		command = rootReadOnlyProbe("root@fixture", command)
		command = strings.Replace(command, `[ "$(id -u)" -gt 0 ]`, `[ "$(id -u)" -eq 0 ]`, 1)
	}
	output, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", command).CombinedOutput()
	var inventory PythonInventory
	if err != nil || !decodeDockerRecord(string(output), &inventory) || len(inventory.Packages) != 1 ||
		inventory.Packages[0] != (PythonPackage{Name: "fixture-package", Version: "1.2", Scope: "local"}) {
		t.Fatalf("unexpected Python inventory: %s (%v)", output, err)
	}
}
