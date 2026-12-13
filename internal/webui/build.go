package webui

import (
	"runtime/debug"
	"strings"
)

const sourceVersion = "v1.4.0"

// Release and branch builds set these through the Go linker.
var releaseVersion string
var updateChannel string

func InstalledRelease() string { return releaseVersion }

func InstalledBranch() (channel, revision string) {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" {
				revision = setting.Value
			}
			if setting.Key == "vcs.modified" && setting.Value == "true" {
				return updateChannel, ""
			}
		}
	}
	return updateChannel, revision
}

func clientBuildLabel() string {
	if releaseVersion != "" {
		return releaseVersion
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return sourceVersion + " · Development build"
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
	label := sourceVersion
	if updateChannel != "" {
		label += " · " + updateChannel
	}
	if revision == "" {
		if updateChannel == "" {
			return label + " · Development build"
		}
		return label
	}
	if modified {
		revision += " (modified)"
	}
	return label + " · " + revision
}
