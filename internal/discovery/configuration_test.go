package discovery

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxBaselineProbeInIsolatedDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the probe requires an unprivileged account")
	}
	root := t.TempDir()
	for _, dir := range []string{"fs", "kernel"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(root, "fs", "protected_hardlinks")
	if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	restricted := filepath.Join(root, "kernel", "dmesg_restrict")
	if err := os.WriteFile(restricted, []byte("sentinel-not-for-output\n"), 0000); err != nil {
		t.Fatal(err)
	}
	probe := strings.ReplaceAll(linuxBaselineCommand, "/proc/sys/", root+"/")
	run := func() LinuxBaseline {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "/bin/sh", "-c", probe).Output()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "sentinel-not-for-output") {
			t.Fatal("unexpected raw probe output")
		}
		result, err := parseLinuxBaseline(string(out))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := run(); result != (LinuxBaseline{"1", "missing", "permission_denied"}) {
		t.Fatalf("unexpected states: %+v", result)
	}
	if err := os.Chmod(restricted, 0600); err != nil {
		t.Fatal(err)
	}
	if result := run(); result != (LinuxBaseline{"1", "missing", "unavailable"}) {
		t.Fatalf("unexpected values were not reduced to unavailable: %+v", result)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "1\n" {
		t.Fatalf("probe modified fixture: %q, %v", raw, err)
	}
}

func TestLinuxBaselineRejectsMalformedEvidence(t *testing.T) {
	const input = "serverupdateops-linux-baseline-v1\nfs.protected_hardlinks\t0\nfs.protected_symlinks\t1\nkernel.dmesg_restrict\tmissing\nend\n"
	if _, err := parseLinuxBaseline(input); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		strings.TrimSuffix(input, "end\n"),
		strings.Replace(input, "fs.protected_symlinks", "fs.protected_hardlinks", 1),
		strings.Replace(input, "\t0", "\t0\textra", 1),
		input + "extra\n",
	} {
		if _, err := parseLinuxBaseline(invalid); !errors.Is(err, ErrConfigurationEvidence) {
			t.Fatalf("accepted malformed evidence: %v", err)
		}
	}
}
