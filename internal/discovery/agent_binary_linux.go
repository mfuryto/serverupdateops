package discovery

import (
	"debug/buildinfo"
	"debug/elf"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/mfuryto/serverupdateops/internal/agentwire"
)

type agentInstallPeer struct {
	user, arch string
	armLevel   int
}

func parseAgentInstallTarget(output string) (agentInstallPeer, error) {
	fields := strings.Fields(output)
	if len(fields) != 4 || !agentLogin.MatchString(fields[0]) {
		return agentInstallPeer{}, ErrAgentInstall
	}
	if fields[1] != "Linux" {
		return agentInstallPeer{}, ErrAgentArchitecture
	}
	peer := agentInstallPeer{user: fields[0]}
	switch fields[2] + "/" + fields[3] {
	case "x86_64/64":
		peer.arch = "amd64"
	case "aarch64/64", "arm64/64":
		peer.arch = "arm64"
	case "armv6l/32":
		peer.arch, peer.armLevel = "arm", 6
	case "armv7l/32", "armv8l/32", "aarch64/32", "arm64/32":
		peer.arch, peer.armLevel = "arm", 7
	default:
		return agentInstallPeer{}, ErrAgentArchitecture
	}
	return peer, nil
}

func agentBinaryFor(peer agentInstallPeer) (*os.File, error) {
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, ErrAgentBinary
	}
	if peer.arch == runtime.GOARCH && validateAgentELF(self, peer) == nil {
		return self, nil
	}
	controllerInfo, err := buildinfo.Read(self)
	self.Close()
	if err != nil {
		return nil, ErrAgentBinary
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, ErrAgentBinary
	}
	return openAgentCompanion(filepath.Dir(executable), peer, controllerInfo)
}

func openAgentCompanion(controllerDir string, peer agentInstallPeer, controllerInfo *buildinfo.BuildInfo) (*os.File, error) {
	directory := filepath.Join(controllerDir, "serverupdateops-agents")
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || !trustedAgentArtifact(info) {
		return nil, ErrAgentCompanion
	}
	path := filepath.Join(directory, "serverupdateops-linux-"+peer.arch)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrAgentCompanion
	}
	binary := os.NewFile(uintptr(fd), path)
	info, err = binary.Stat()
	if err != nil || !info.Mode().IsRegular() || !trustedAgentArtifact(info) || info.Size() > agentwire.MaxBinary ||
		validateAgentELF(binary, peer) != nil || !matchingAgentBuild(controllerInfo, binary) {
		binary.Close()
		return nil, ErrAgentCompanion
	}
	return binary, nil
}

func trustedAgentArtifact(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && (stat.Uid == 0 || int(stat.Uid) == os.Geteuid()) && info.Mode().Perm()&0o022 == 0
}

func matchingAgentBuild(controller *buildinfo.BuildInfo, binary io.ReaderAt) bool {
	agent, err := buildinfo.Read(binary)
	return err == nil && matchingAgentBuildInfo(controller, agent)
}

func matchingAgentBuildInfo(controller, agent *buildinfo.BuildInfo) bool {
	if agent.Path != controller.Path || agent.Main.Path != controller.Main.Path ||
		agent.Main.Version == "" || agent.Main.Version != controller.Main.Version || agent.GoVersion != controller.GoVersion {
		return false
	}
	if agent.Main.Sum != "" || controller.Main.Sum != "" {
		return agent.Main.Sum == controller.Main.Sum
	}
	revision := buildSetting(controller, "vcs.revision")
	return revision != "" && buildSetting(agent, "vcs.revision") == revision &&
		buildSetting(agent, "vcs.modified") == "false" && buildSetting(controller, "vcs.modified") == "false"
}

func buildSetting(info *buildinfo.BuildInfo, key string) string {
	for _, setting := range info.Settings {
		if setting.Key == key {
			return setting.Value
		}
	}
	return ""
}

func validateAgentELF(binary io.ReaderAt, peer agentInstallPeer) error {
	file, err := elf.NewFile(binary)
	if err != nil {
		return ErrAgentBinary
	}
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64, "arm": elf.EM_ARM}
	class := elf.ELFCLASS64
	if peer.arch == "arm" {
		class = elf.ELFCLASS32
	}
	if file.Machine != machines[peer.arch] || file.Class != class || file.Data != elf.ELFDATA2LSB {
		return ErrAgentArchitecture
	}
	for _, segment := range file.Progs {
		if segment.Type == elf.PT_INTERP {
			return ErrAgentBinary
		}
	}
	if peer.arch == "arm" {
		info, err := buildinfo.Read(binary)
		if err != nil {
			return ErrAgentBinary
		}
		value, _, _ := strings.Cut(buildSetting(info, "GOARM"), ",")
		level, err := strconv.Atoi(value)
		if err != nil || level < 5 || level > peer.armLevel {
			return ErrAgentArchitecture
		}
	}
	return nil
}
