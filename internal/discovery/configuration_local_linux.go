package discovery

import (
	"errors"
	"io"
	"os"
	"syscall"
)

var ErrLocalConfigurationRoot = errors.New("run the local configuration assessment as an unprivileged user")

// InspectLocalLinuxBaseline reads the same fixed live settings as the SSH
// probe. The local collector opens the procfs entries directly.
func InspectLocalLinuxBaseline() (LinuxBaseline, error) {
	if os.Geteuid() == 0 {
		return LinuxBaseline{}, ErrLocalConfigurationRoot
	}
	return LinuxBaseline{
		ProtectedHardlinks: observeLocalSetting("/proc/sys/fs/protected_hardlinks"),
		ProtectedSymlinks:  observeLocalSetting("/proc/sys/fs/protected_symlinks"),
		DmesgRestrict:      observeLocalSetting("/proc/sys/kernel/dmesg_restrict"),
	}, nil
}

func observeLocalSetting(path string) string {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return localSettingError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return localSettingError(err)
	}
	if !info.Mode().IsRegular() {
		return "unavailable"
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16))
	if err != nil {
		return localSettingError(err)
	}
	switch string(raw) {
	case "0\n":
		return "0"
	case "1\n":
		return "1"
	default:
		return "unavailable"
	}
}

func localSettingError(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	default:
		return "unavailable"
	}
}
