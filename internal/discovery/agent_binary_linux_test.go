package discovery

import (
	"errors"
	"testing"
)

func TestAgentInstallationUsesTargetKernelAndUserspace(t *testing.T) {
	for _, tc := range []struct {
		machine string
		bits    string
		arch    string
		arm     int
	}{
		{"x86_64", "64", "amd64", 0},
		{"aarch64", "64", "arm64", 0},
		{"aarch64", "32", "arm", 7},
		{"armv6l", "32", "arm", 6},
		{"armv7l", "32", "arm", 7},
		{"armv8l", "32", "arm", 7},
		{"i686", "32", "", 0},
		{"armv5l", "32", "", 0},
		{"armv7l", "64", "", 0},
	} {
		t.Run(tc.machine+"/"+tc.bits, func(t *testing.T) {
			peer, err := parseAgentInstallTarget("operator\nLinux\n" + tc.machine + "\n" + tc.bits + "\n")
			if tc.arch == "" {
				if !errors.Is(err, ErrAgentArchitecture) {
					t.Fatalf("unsupported architecture returned %+v, %v", peer, err)
				}
				return
			}
			if err != nil || peer != (agentInstallPeer{user: "operator", arch: tc.arch, armLevel: tc.arm}) {
				t.Fatalf("unexpected target architecture: %+v (%v)", peer, err)
			}
		})
	}
}
