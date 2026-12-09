package discovery

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestComposeProbeCanonicalFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("Compose discovery requires an unprivileged account")
	}
	dir := t.TempDir()
	first := filepath.Join(dir, "compose.yml")
	second := filepath.Join(dir, "override.yml")
	for _, name := range []string{first, second} {
		if err := os.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(files ...string) ([]byte, error) {
		cmd := exec.Command("/bin/sh", "-c", composeFilesCommand)
		cmd.Stdin = strings.NewReader(dir + "\n" + strings.Join(files, "\n") + "\n")
		return cmd.Output()
	}
	data, err := run(first, second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseComposeFiles(string(data), 2)
	want := ComposeFiles{Directory: dir, Files: []ComposeFile{
		{Path: first, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(first)))},
		{Path: second, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(second)))},
	}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("canonical file evidence: %+v (%v)", got, err)
	}
	link := filepath.Join(dir, "outside.yml")
	outside := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(outside, []byte("SYNTHETIC"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := run(link); err == nil {
		t.Fatal("hashed a Compose file that resolved outside the directory")
	}
	if ValidComposePaths(dir, []string{first + "\n" + second}) {
		t.Fatal("accepted a path containing an injected protocol line")
	}
}
