package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestApprovedBranchCannotBuildANewBranchTip(t *testing.T) {
	root := t.TempDir()
	tools := filepath.Join(root, "tools")
	if err := os.Mkdir(tools, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"id":        "printf '1000\\n'\n",
		"systemctl": "exit 0\n",
		"curl":      "exit 1\n",
		"git": `case " $* " in
  *" init "*) mkdir -p "$3";;
  *" checkout "*) :;;
  *" fetch "*) :;;
  " rev-parse HEAD ") printf '%s\n' "$MOVED_REVISION";;
  *) exit 1;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(tools, name), []byte("#!/bin/sh\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.Replace(BranchUpdater, `bin="$HOME/.local/bin"`, `bin="$FIXTURE_BIN"`, 1)
	if script == BranchUpdater {
		t.Fatal("fixture could not isolate the installation directory")
	}
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-s", "--", "staging", strings.Repeat("a", 40))
	cmd.Env = append(os.Environ(), "PATH="+tools+":"+os.Getenv("PATH"),
		"FIXTURE_BIN="+filepath.Join(root, "install"), "MOVED_REVISION="+strings.Repeat("b", 40))
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "The branch changed.") ||
		strings.Contains(string(out), "Building") {
		t.Fatalf("an unapproved revision reached the build: %v (%s)", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "install", "serverupdateops")); !os.IsNotExist(err) {
		t.Fatalf("the unapproved branch affected the workstation binary: %v", err)
	}
}
