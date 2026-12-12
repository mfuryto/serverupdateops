package discovery

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAgentBootstrapInstallsOnlyMissingJQ(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires the bootstrap's Python interpreter")
	}
	const fixture = `
import ast, contextlib, io, os, shutil, subprocess, sys
from unittest.mock import patch

# Execute the dependency function alone. All package commands are mocked.
tree = ast.parse(sys.stdin.read())
function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "ensure_jq")
exec(compile(ast.Module(body=[function], type_ignores=[]), "<bootstrap>", "exec"))

def check(has_jq, has_apt, fail=False):
    paths = ["/usr/bin/jq"] if has_jq else [None, "/usr/bin/jq"]
    output = io.StringIO()
    with patch.object(shutil, "which", side_effect=paths), patch.object(os, "access", return_value=has_apt), patch.object(subprocess, "run") as run, contextlib.redirect_stdout(output):
        if fail:
            run.side_effect = subprocess.CalledProcessError(100, "apt-get")
            try:
                ensure_jq()
            except SystemExit as error:
                assert error.code == 0
            else:
                raise AssertionError("bootstrap continued after APT failed")
            assert output.getvalue() == "serverupdateops-agent-dependency-v1\n"
            assert run.call_count == 1
        else:
            ensure_jq()
            assert not output.getvalue()
            if has_jq or not has_apt:
                run.assert_not_called()
                return
            refresh, install, verify = run.call_args_list
            assert refresh.args[0][-1] == "update"
            assert install.args[0][-2:] == ["install", "jq"]
            for flag in ["--no-remove", "--no-install-recommends", "APT::Get::AllowUnauthenticated=false"]:
                assert flag in install.args[0]
            assert install.kwargs["env"]["DEBIAN_FRONTEND"] == "noninteractive"
            assert install.kwargs["stdin"] == subprocess.DEVNULL
            assert verify.args[0] == ["/usr/bin/jq", "--version"]

check(True, True)
check(False, False)
check(False, True)
check(False, True, fail=True)
`
	cmd := exec.CommandContext(t.Context(), python, "-I", "-S", "-c", fixture)
	cmd.Stdin = strings.NewReader(agentBootstrap)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("dependency bootstrap fixture failed: %v\n%s", err, out)
	}
}
