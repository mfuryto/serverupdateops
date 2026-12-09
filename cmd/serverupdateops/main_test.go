package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalCommands(t *testing.T) {
	config, state := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_STATE_HOME", state)
	configFile := filepath.Join(config, "serverupdateops", "config.json")
	stateFile := filepath.Join(state, "serverupdateops", "state.json")
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(input string, status int, args ...string) string {
		t.Helper()
		var output, diagnostics bytes.Buffer
		code := run(context.Background(), args, strings.NewReader(input), &output, &diagnostics)
		if code != status || strings.Contains(output.String()+diagnostics.String(), "SECRET-CANARY") {
			t.Fatalf("%q: code %d; output %q; diagnostics %q", args, code, &output, &diagnostics)
		}
		return output.String() + diagnostics.String()
	}
	invoke("", 0, "help")
	invoke("", 2, "not-a-command")
	invoke("", 1, "state", "status")
	invoke("", 0, "config", "init")
	invoke("", 0, "state", "init")
	invoke("", 1, "state", "restore")
	original := invoke("", 0, "state", "status")
	invoke("", 0, "state", "init")
	if got := invoke("", 0, "state", "status"); got != original {
		t.Fatal("init changed initialized state")
	}
	invoke("", 0, "state", "backup")
	write(stateFile, `{"SECRET-CANARY":`)
	if got := invoke("", 1, "state", "status"); !strings.Contains(got, "corrupt") {
		t.Fatalf("missing corruption diagnostic: %s", got)
	}
	invoke("", 1, "state", "init")
	invoke("", 1, "state", "backup")
	invoke("", 0, "state", "restore")
	if got := invoke("", 0, "state", "status"); got != original {
		t.Fatal("restore changed backed-up state")
	}
	unsupported := `{"schema_version":2,"created_at":"2026-01-01T00:00:00Z"}`
	write(stateFile, unsupported)
	invoke("", 1, "state", "restore")
	if data, err := os.ReadFile(stateFile); err != nil || string(data) != unsupported {
		t.Fatal("restore overwrote unsupported state")
	}
	invoke("", 1, "tui")
	write(stateFile, original)
	write(filepath.Join(filepath.Dir(stateFile), "state.backup.json"), "SECRET-CANARY")
	invoke("", 1, "state", "restore")
	if got := invoke("", 0, "state", "status"); got != original {
		t.Fatal("invalid backup modified healthy state")
	}

	const legacy = `{"schema_version":0,"compact":true}`
	write(configFile, legacy)
	if got := invoke("", 1, "config", "show"); !strings.Contains(got, "config migrate") {
		t.Fatalf("missing migration diagnostic: %s", got)
	}
	invoke("", 0, "config", "migrate")
	invoke("", 0, "config", "migrate")
	if got := invoke("", 0, "config", "show"); got != "{\"schema_version\":1,\"compact_view\":true}\n" {
		t.Fatalf("migration did not preserve compact view: %s", got)
	}
	if backup, err := os.ReadFile(filepath.Join(filepath.Dir(configFile), "config.backup.json")); err != nil || string(backup) != legacy {
		t.Fatalf("legacy backup incorrect: %s (%v)", backup, err)
	}
	view := invoke("SECRET-CANARY\nr\nq\n", 0, "tui")
	if strings.Count(view, "Local state initialized:") != 2 || strings.Contains(view, "State schema:") {
		t.Fatalf("unexpected compact view: %s", view)
	}
}

func TestInventoryCommands(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("XDG_STATE_HOME", root)
	invoke := func(status int, args ...string) string {
		t.Helper()
		var output, diagnostics bytes.Buffer
		code := run(context.Background(), append([]string{"inventory"}, args...), strings.NewReader(""), &output, &diagnostics)
		if code != status || strings.Contains(output.String()+diagnostics.String(), "SECRET-CANARY") {
			t.Fatalf("%q: code %d; output %q; diagnostics %q", args, code, &output, &diagnostics)
		}
		return output.String() + diagnostics.String()
	}
	if got := invoke(0, "list"); got != "{\"schema_version\":1,\"hosts\":[]}\n" {
		t.Fatalf("unexpected empty inventory: %s", got)
	}
	invoke(1, "discover", "missing")
	invoke(1, "add", "rejected", "host;SECRET-CANARY")
	invoke(0, "add", "--environment", "test", "--groups", "fleet,lab", "--tags", "demo", "ubuntu", "test-bastion-alias")
	invoke(0, "add", "debian", "2001:db8::1")
	invoke(1, "add", "debian", "192.0.2.10")
	list := invoke(0, "list")
	if !strings.Contains(list, `"destination":"2001:db8::1"`) ||
		!strings.Contains(list, `"groups":["fleet","lab"]`) || strings.Index(list, "debian") > strings.Index(list, "ubuntu") {
		t.Fatalf("unexpected inventory: %s", list)
	}
	path := filepath.Join(root, "serverupdateops", "inventory.json")
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"hosts":[{"id":"safe","destination":"host","SECRET-CANARY":true}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(1, "list")
	invoke(1, "add", "new-host", "host")
}

func TestInventoryImportPreviewAndApply(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("XDG_STATE_HOME", root)
	invoke := func(code int, data string, args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(context.Background(), append([]string{"inventory"}, args...), strings.NewReader(data), &stdout, &stderr); got != code {
			t.Fatalf("%q: code %d, want %d; stdout %s; stderr %s", args, got, code, &stdout, &stderr)
		}
		result := stdout.String() + stderr.String()
		if strings.Contains(result, "SECRET-CANARY") {
			t.Fatal("import echoed unvalidated input")
		}
		return result
	}
	const fixture = `{"schema_version":1,"hosts":[{"id":"ubuntu","destination":"ubuntu-lab","bastion":"jump-lab"},{"id":"debian","destination":"192.0.2.10"}]}`
	preview := invoke(0, fixture, "import", "-")
	if !strings.Contains(preview, `"applied":false`) || !strings.Contains(preview, `"bastion":"jump-lab"`) {
		t.Fatalf("unexpected preview: %s", preview)
	}
	if _, err := os.Stat(filepath.Join(root, "serverupdateops")); !os.IsNotExist(err) {
		t.Fatalf("preview created local storage or returned unexpected error: %v", err)
	}
	invoke(0, fixture, "import", "--apply", "-")
	if result := invoke(0, fixture, "import", "--apply", "-"); !strings.Contains(result, `"additions":[],"unchanged":2`) {
		t.Fatalf("repeat import was not a no-op: %s", result)
	}
	before := invoke(0, "", "list")
	const conflict = `{"schema_version":1,"hosts":[{"id":"new","destination":"new-host"},{"id":"ubuntu","destination":"different"}]}`
	invoke(1, conflict, "import", "--apply", "-")
	invoke(1, `{"schema_version":2,"hosts":[]}`, "import", "--apply", "-")
	invoke(1, `{"schema_version":1,"hosts":[{"id":"a","destination":"target","bastion":"bad;SECRET-CANARY"}]}`, "import", "--apply", "-")
	invoke(1, `{"schema_version":1,"hosts":[{"id":"a","destination":"target"},{"id":"a","destination":"target"}]}`, "import", "--apply", "-")
	invoke(1, strings.Repeat("x", 65<<10), "import", "--apply", "-")
	if after := invoke(0, "", "list"); after != before {
		t.Fatal("rejected import modified inventory")
	}

	source := filepath.Join(root, "input.json")
	if err := os.WriteFile(source, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(0, "", "import", source)
	link := filepath.Join(root, "alias.json")
	if err := os.Symlink(source, link); err != nil {
		t.Fatal(err)
	}
	invoke(1, "", "import", "--apply", link)
}
