package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebServiceCodeIsPrivate(t *testing.T) {
	runtime := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtime)
	code := strings.Repeat("a", 64)
	maintenance := strings.Repeat("b", 64)
	if err := saveWebServiceCodes(code, maintenance); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(runtime, "serverupdateops-web", webAccessFile)
	for _, check := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(path), 0700}, {path, 0600}, {filepath.Join(filepath.Dir(path), webMaintenanceFile), 0600}} {
		info, err := os.Stat(check.path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != check.mode {
			t.Fatalf("mode = %o, want %o", info.Mode().Perm(), check.mode)
		}
	}
	var output bytes.Buffer
	if err := printWebServiceCode(&output, webAccessFile); err != nil || output.String() != code+"\n" {
		t.Fatalf("could not read the private access code: %v", err)
	}
	output.Reset()
	if err := printWebServiceCode(&output, webMaintenanceFile); err != nil || output.String() != maintenance+"\n" {
		t.Fatalf("could not read the separate maintenance code: %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := printWebServiceCode(&output, webAccessFile); err == nil || output.Len() != 0 {
		t.Fatal("invalid access code was printed")
	}
}

func TestWebServiceUnitInstallPreservesExistingUnit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "user")
	for range 2 {
		if err := writeWebServiceUnit(dir); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, webServiceName)
	const custom = "# existing local unit\n"
	if err := os.WriteFile(path, []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeWebServiceUnit(dir); err == nil {
		t.Fatal("installation replaced an existing custom unit")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != custom {
		t.Fatalf("existing unit changed: %q (%v)", got, err)
	}
}
