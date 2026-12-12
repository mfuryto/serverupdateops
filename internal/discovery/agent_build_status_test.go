package discovery

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
)

func TestInstalledAgentMatchesExactPlatformArtifact(t *testing.T) {
	binary := []byte("fixture ARM artifact")
	path := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(path, binary, 0600); err != nil {
		t.Fatal(err)
	}
	open := func(peer agentInstallPeer) (*os.File, error) {
		t.Helper()
		if peer.arch != "arm" || peer.armLevel != 7 {
			t.Fatalf("incorrect agent artifact selected for 32-bit ARM userspace: %+v", peer)
		}
		return os.Open(path)
	}
	for _, tc := range []struct {
		digest       [sha256.Size]byte
		suffix       string
		match, valid bool
	}{
		{sha256.Sum256(binary), agentwire.Path, true, true},
		{sha256.Sum256([]byte("different binary, same protocol")), agentwire.Path, false, true},
		{sha256.Sum256(binary), "/unexpected/path", false, false},
	} {
		response := fmt.Sprintf("operator\nLinux\naarch64\n32\n%x  %s\n", tc.digest, tc.suffix)
		match, err := matchAgentArtifact(response, open)
		if match != tc.match || (err == nil) != tc.valid {
			t.Errorf("agent comparison = %v, %v; want match=%v valid=%v", match, err, tc.match, tc.valid)
		}
	}
}
