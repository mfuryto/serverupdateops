package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestObserveLocalSetting(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "setting")
	if got := observeLocalSetting(path); got != "missing" {
		t.Fatalf("missing: %s", got)
	}
	for _, tc := range []struct{ input, want string }{{"1\n", "1"}, {"0\n", "0"}, {"123\n", "unavailable"}, {string(make([]byte, 64)), "unavailable"}} {
		if err := os.WriteFile(path, []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		if got := observeLocalSetting(path); got != tc.want {
			t.Fatalf("got %s, want %s", got, tc.want)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if got := observeLocalSetting(link); got != "unavailable" {
		t.Fatalf("symlink: %s", got)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		if got := observeLocalSetting(path); got != "permission_denied" {
			t.Fatalf("permissions: %s", got)
		}
	}
}
