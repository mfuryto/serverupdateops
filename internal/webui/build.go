package webui

import (
	"runtime/debug"
	"strings"
)

// Release and branch builds set these through the Go linker.
var releaseVersion string
var updateChannel string

func InstalledRelease() string { return releaseVersion }

func clientBuildLabel() string {
	if releaseVersion != "" {
		return releaseVersion
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "Development build"
	}
	if strings.HasPrefix(info.Main.Version, "v") && updateChannel == "" {
		return info.Main.Version
	}
	var revision string
	var modified bool
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value[:min(7, len(setting.Value))]
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if revision == "" {
		return "Development build"
	}
	if modified {
		revision += " (modified)"
	}
	if updateChannel != "" {
		return updateChannel + " · " + revision
	}
	return "Build " + revision
}
