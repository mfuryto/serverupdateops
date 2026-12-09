package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const credentialLimit = 16 << 10

var helperName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

type credentials struct {
	Username string
	Secret   string
}

type credentialProvider func(context.Context, string) (credentials, error)

func dockerCredentials(ctx context.Context, authority string) (credentials, error) {
	dir := os.Getenv("DOCKER_CONFIG")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return credentials{}, nil
		}
		dir = filepath.Join(home, ".docker")
	}
	fd, err := syscall.Open(filepath.Join(dir, "config.json"), syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return credentials{}, nil
	}
	if err != nil {
		return credentials{}, ErrAuth
	}
	file := os.NewFile(uintptr(fd), "Docker credential configuration")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return credentials{}, ErrAuth
	}
	// Docker's config is operator-controlled. Only helper selectors are used.
	var config struct {
		Helpers map[string]string `json:"credHelpers"`
		Store   string            `json:"credsStore"`
	}
	raw, err := boundedRead(file, 256<<10)
	if err != nil || json.Unmarshal(raw, &config) != nil {
		return credentials{}, ErrAuth
	}
	suffix := config.Helpers[authority]
	if suffix == "" {
		suffix = config.Store
	}
	if suffix == "" {
		return credentials{}, nil
	}
	if !helperName.MatchString(suffix) {
		return credentials{}, ErrAuth
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker-credential-"+suffix, "get")
	cmd.Stdin = strings.NewReader(authority)
	var output cappedBuffer
	cmd.Stdout = &output
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		if strings.TrimSpace(output.buffer.String()) == "credentials not found in native keychain" {
			return credentials{}, nil
		}
		return credentials{}, ErrAuth
	}
	var result credentials
	if json.Unmarshal(output.buffer.Bytes(), &result) != nil || result.Username == "" || result.Secret == "" ||
		result.Username == "<token>" || strings.ContainsAny(result.Username, ":\r\n\x00") ||
		strings.ContainsAny(result.Secret, "\r\n\x00") {
		return credentials{}, ErrAuth
	}
	return result, nil
}

type cappedBuffer struct{ buffer bytes.Buffer }

func (b *cappedBuffer) Write(data []byte) (int, error) {
	if len(data) > credentialLimit-b.buffer.Len() {
		return 0, ErrAuth
	}
	return b.buffer.Write(data)
}
