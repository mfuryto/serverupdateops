package discovery

import (
	"debug/buildinfo"
	"errors"
	"runtime/debug"
	"testing"
)

func TestMatchingAgentBuildInfo(t *testing.T) {
	controller := buildinfo.BuildInfo{
		Path:      "example.org/ops/cmd/ops",
		GoVersion: "go1.26.12",
		Main:      debug.Module{Path: "example.org/ops", Version: "v0.2.0"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "reviewed-commit"},
			{Key: "vcs.modified", Value: "false"},
		},
	}
	agent := controller
	if !matchingAgentBuildInfo(&controller, &agent) {
		t.Fatal("versioned binaries from the same clean checkout should match")
	}
	for _, setting := range []debug.BuildSetting{
		{Key: "vcs.revision", Value: "different-commit"},
		{Key: "vcs.modified", Value: "true"},
	} {
		agent.Settings = append(append([]debug.BuildSetting(nil), setting), controller.Settings...)
		if matchingAgentBuildInfo(&controller, &agent) {
			t.Fatalf("unexpected match for %s=%s", setting.Key, setting.Value)
		}
	}
	agent.Settings = nil
	if matchingAgentBuildInfo(&controller, &agent) {
		t.Fatal("a version number alone should not identify a build")
	}
	controller.Main.Sum, agent.Main.Sum = "h1:fixture", "h1:fixture"
	if !matchingAgentBuildInfo(&controller, &agent) {
		t.Fatal("matching module checksums should identify a build")
	}
	agent.Main.Sum = "h1:different"
	agent.Settings = controller.Settings
	if matchingAgentBuildInfo(&controller, &agent) {
		t.Fatal("different module checksums should block a match even with the same revision")
	}
}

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
