package webui

import (
	"strings"
	"testing"
)

func TestBranchVersionIsShownSeparatelyFromSignedRelease(t *testing.T) {
	channel, release := updateChannel, releaseVersion
	t.Cleanup(func() { updateChannel, releaseVersion = channel, release })
	releaseVersion = ""
	for _, branch := range []string{"main", "staging"} {
		updateChannel = branch
		if label := clientBuildLabel(); !strings.HasPrefix(label, sourceVersion+" · "+branch) {
			t.Fatalf("unexpected %s label: %q", branch, label)
		}
		if InstalledRelease() != "" {
			t.Fatal("a source build must leave the signed release version empty")
		}
	}
	updateChannel, releaseVersion = "", "v1.0.0"
	if label := clientBuildLabel(); label != releaseVersion || InstalledRelease() != releaseVersion {
		t.Fatalf("unexpected signed release label: %q", label)
	}
}
