package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIntelligenceCLIRejectsUnsafeInput(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(base, "state"))
	regular := filepath.Join(base, "file")
	if err := os.WriteFile(regular, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		regular: "invalid intelligence bundle",
		link:    "could not open intelligence input",
		base:    "intelligence input must be a regular file",
		"-":     "invalid intelligence bundle",
	} {
		var output, diagnostics bytes.Buffer
		code := run(context.Background(), []string{"intelligence", "import", path}, strings.NewReader("{}"), &output, &diagnostics)
		if code != 1 || output.Len() != 0 || !strings.Contains(diagnostics.String(), want) {
			t.Errorf("import %q returned %d, stdout %q, stderr %q", path, code, &output, &diagnostics)
		}
	}
}
