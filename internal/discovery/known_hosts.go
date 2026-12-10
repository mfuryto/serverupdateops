package discovery

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var ErrKnownHostKey = errors.New("no reusable Ed25519 host key was verified; check the SSH route and known_hosts or save an independently verified key in Inventory")

// KnownHostKey captures the raw key from an authenticated OpenSSH connection.
// OpenSSH checks the configured trust files and revocations before returning it.
func (s SSH) KnownHostKey(ctx context.Context, destination, bastion string) (string, error) {
	if target.ValidateDestination(destination) != nil || (bastion != "" && target.ValidateDestination(bastion) != nil) {
		return "", ErrKnownHostKey
	}
	binary, err := exec.LookPath("ssh")
	if err != nil {
		return "", ErrUnavailable
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return "", ErrUnavailable
	}
	configCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	args := append([]string{"-G"}, s.arguments(binary, destination, bastion, "true", false)...)
	command := exec.CommandContext(configCtx, binary, args...)
	command.WaitDelay = time.Second
	config := limitedBuffer{overflow: cancel, limit: 128 << 10}
	command.Stdout = &config
	if err := command.Run(); err != nil || config.exceeded || !canCaptureKnownHostKey(config.buffer.String()) {
		return "", ErrKnownHostKey
	}
	dir, err := os.MkdirTemp("/tmp", "serverupdateops-host-key-*")
	if err != nil {
		return "", ErrTransport
	}
	defer os.RemoveAll(dir)
	s.hostKey = ""
	s.hostKeyCapture = filepath.Join(dir, "key")
	if _, err := s.runBounded(ctx, destination, bastion, "true", "", 2048); err != nil {
		if errors.Is(err, ErrTransport) {
			return "", ErrKnownHostKey
		}
		return "", err
	}
	data, err := os.ReadFile(s.hostKeyCapture)
	key := strings.TrimSuffix(string(data), "\n")
	if err != nil || rolloutwire.ValidateHostKey(key) != nil {
		return "", ErrKnownHostKey
	}
	return key, nil
}

func canCaptureKnownHostKey(config string) bool {
	ed25519 := false
	for line := range strings.SplitSeq(config, "\n") {
		name, value, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		switch name {
		case "knownhostscommand":
			// Preserve custom providers, which may publish revocations.
			if strings.TrimSpace(value) != "none" {
				return false
			}
		case "hostkeyalgorithms":
			ed25519 = slices.Contains(strings.Split(strings.TrimSpace(value), ","), "ssh-ed25519")
		}
	}
	return ed25519
}
