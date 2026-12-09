// Package discovery collects bounded, read-only evidence using system OpenSSH.
package discovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/target"
)

const outputLimit = 32 << 10

var (
	ErrKeyChanged    = errors.New("SSH host key changed")
	ErrKeyUnverified = errors.New("SSH host key could not be verified")
	ErrAuth          = errors.New("SSH authentication failed")
	ErrUnreachable   = errors.New("SSH target unreachable")
	ErrTimeout       = errors.New("SSH discovery timed out")
	ErrOutput        = errors.New("SSH output exceeded its limit")
	ErrTransport     = errors.New("SSH connection or remote probe failed")
	ErrUnavailable   = errors.New("system OpenSSH client unavailable")
)

type SSH struct {
	// ConfigFile is an optional trusted OpenSSH configuration used by fixtures.
	// The CLI uses OpenSSH's normal configuration.
	ConfigFile string
}

func (s SSH) Discover(ctx context.Context, destination string) (Facts, error) {
	if err := target.ValidateDestination(destination); err != nil {
		return Facts{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", s.arguments(destination)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	stdout := limitedBuffer{overflow: cancel}
	stderr := limitedBuffer{overflow: cancel}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	switch {
	case stdout.exceeded || stderr.exceeded:
		return Facts{}, ErrOutput
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return Facts{}, ErrTimeout
	case ctx.Err() != nil:
		return Facts{}, ctx.Err()
	case errors.Is(err, exec.ErrNotFound):
		return Facts{}, ErrUnavailable
	case err != nil:
		return Facts{}, classify(stderr.buffer.String(), err)
	}
	return parseFacts(stdout.buffer.String())
}

func (s SSH) arguments(destination string) []string {
	args := []string{
		"-n", "-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "ConnectTimeout=5",
		"-o", "ConnectionAttempts=1",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "Tunnel=no",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "PermitLocalCommand=no",
		"-o", "ForkAfterAuthentication=no",
		"-o", "RemoteCommand=none",
		"-o", "SessionType=default",
	}
	if s.ConfigFile != "" {
		args = append(args, "-F", s.ConfigFile)
	}
	return append(args, "--", destination, factsCommand)
}

type limitedBuffer struct {
	buffer   bytes.Buffer
	exceeded bool
	overflow func()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := outputLimit - b.buffer.Len()
	if len(p) > room {
		b.exceeded = true
		b.overflow()
	}
	b.buffer.Write(p[:min(len(p), room)])
	return len(p), nil
}

func classify(diagnostic string, err error) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 255 {
		return ErrTransport
	}
	switch {
	case strings.Contains(diagnostic, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		return ErrKeyChanged
	case strings.Contains(diagnostic, "Host key verification failed"):
		return ErrKeyUnverified
	case strings.Contains(diagnostic, "Permission denied ("):
		return ErrAuth
	case strings.Contains(diagnostic, "Connection timed out"):
		return ErrTimeout
	case strings.Contains(diagnostic, "Connection refused"),
		strings.Contains(diagnostic, "No route to host"),
		strings.Contains(diagnostic, "Network is unreachable"),
		strings.Contains(diagnostic, "Could not resolve hostname"):
		return ErrUnreachable
	default:
		return ErrTransport
	}
}
