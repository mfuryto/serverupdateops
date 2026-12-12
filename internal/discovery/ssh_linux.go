// Package discovery collects bounded, read-only evidence using system OpenSSH.
package discovery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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
	// ReadTimeout allows the disposable VM harness to budget for software emulation.
	ReadTimeout    time.Duration
	hostKey        string
	hostKeyCapture string
	agentLocal     bool
	timeout        time.Duration
}

func (s SSH) Discover(ctx context.Context, destination, bastion string) (Facts, error) {
	output, err := s.run(ctx, destination, bastion, factsCommand, "")
	if err != nil {
		return Facts{}, err
	}
	return parseFacts(output)
}

func (s SSH) run(ctx context.Context, destination, bastion, command, input string) (string, error) {
	return s.runBounded(ctx, destination, bastion, command, input, outputLimit)
}

func (s SSH) runBounded(ctx context.Context, destination, bastion, command, input string, limit int) (string, error) {
	if s.agentLocal {
		return s.runOnAgent(ctx, command, input, limit)
	}
	return s.runSSH(ctx, destination, bastion, command, input, limit, nil)
}

func (s SSH) runSSH(ctx context.Context, destination, bastion, command, input string, limit int, elevation *sudoExchange) (string, error) {
	if err := target.ValidateDestination(destination); err != nil {
		return "", err
	}
	if bastion != "" {
		if err := target.ValidateDestination(bastion); err != nil {
			return "", err
		}
	}
	binary, err := exec.LookPath("ssh")
	if err != nil {
		return "", ErrUnavailable
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		return "", ErrUnavailable
	}
	timeout := s.timeout
	if timeout == 0 {
		timeout = s.ReadTimeout
	}
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command = rootReadOnlyProbe(destination, command)
	args := s.arguments(binary, destination, bastion, command, input != "" || elevation != nil)
	password := routePassword(ctx, destination, bastion)
	if password.HostKey != "" {
		if s.hostKey != "" && s.hostKey != password.HostKey {
			return "", ErrKeyChanged
		}
		s.hostKey = password.HostKey
	}
	env := append(os.Environ(), "LC_ALL=C")
	if len(password.SSH) != 0 {
		askpass, stop, err := serveSSHPassword(password.SSH)
		if err != nil {
			return "", err
		}
		defer stop()
		env = append(env, askpass...)
		args = append([]string{
			"-o", "BatchMode=no", "-o", "PreferredAuthentications=password",
			"-o", "PasswordAuthentication=yes", "-o", "NumberOfPasswordPrompts=1",
			"-o", "KbdInteractiveAuthentication=no", "-o", "PubkeyAuthentication=no",
			"-o", "NoHostAuthenticationForLocalhost=no", "-o", "VerifyHostKeyDNS=no",
		}, args...)
	}
	if s.hostKey != "" {
		file, err := os.CreateTemp("/tmp", "serverupdateops-known-hosts-*")
		if err != nil {
			return "", ErrTransport
		}
		defer os.Remove(file.Name())
		_, writeErr := file.WriteString("approved-target " + s.hostKey + "\n")
		if errors.Join(writeErr, file.Close()) != nil {
			return "", ErrTransport
		}
		args = append([]string{
			"-o", "HostKeyAlias=approved-target", "-o", "HostKeyAlgorithms=ssh-ed25519",
			"-o", "UserKnownHostsFile=" + file.Name(), "-o", "GlobalKnownHostsFile=/dev/null",
			"-o", "KnownHostsCommand=none", "-o", "VerifyHostKeyDNS=no", "-o", "CheckHostIP=no",
		}, args...)
	}
	if s.hostKeyCapture != "" {
		// This command observes the offered key and provides no trust entries.
		capture := `KnownHostsCommand=/bin/sh -c 'if [ "$1" = HOSTNAME ]; then printf "%%s %%s\n" "$2" "$3" > "$4"; fi' capture %I %t %K ` + s.hostKeyCapture
		args = append([]string{"-o", capture, "-o", "HostKeyAlgorithms=ssh-ed25519",
			"-o", "VerifyHostKeyDNS=no", "-o", "NoHostAuthenticationForLocalhost=no"}, args...)
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	var stdin io.WriteCloser
	if elevation != nil {
		stdin, err = cmd.StdinPipe()
		if err != nil {
			return "", ErrTransport
		}
		defer stdin.Close()
	} else if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = time.Second
	stdout := limitedBuffer{overflow: cancel, limit: limit}
	stderr := limitedBuffer{overflow: cancel, limit: outputLimit}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if elevation != nil {
		cmd.Stderr = io.MultiWriter(&stderr, elevation)
	}

	var elevationErr error
	if elevation == nil {
		err = cmd.Run()
	} else if err = cmd.Start(); err == nil {
		exchangeCtx, stop := context.WithCancel(ctx)
		authenticated := make(chan error, 1)
		go func() {
			authErr := elevation.authenticate(exchangeCtx, stdin, password.Sudo, input)
			if errors.Is(authErr, ErrSudoAuth) {
				_ = cmd.Cancel()
			}
			authenticated <- authErr
		}()
		err = cmd.Wait()
		stop()
		elevationErr = <-authenticated
		if errors.Is(elevationErr, ErrSudoAuth) {
			return "", ErrSudoAuth
		}
	}
	switch {
	case stdout.exceeded || stderr.exceeded:
		return "", ErrOutput
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "", ErrTimeout
	case ctx.Err() != nil:
		return "", ctx.Err()
	case errors.Is(err, exec.ErrNotFound):
		return "", ErrUnavailable
	case err != nil:
		result := classify(stderr.buffer.String(), err)
		if elevationErr != nil && errors.Is(result, ErrTransport) {
			return "", ErrSudoAuth
		}
		return "", result
	}
	return stdout.buffer.String(), nil
}

func rootReadOnlyProbe(destination, command string) string {
	if target.ExplicitRoot(destination) {
		switch command {
		case factsCommand, linuxBaselineCommand, packageInventoryCommand, aptCommand, candidateCommand,
			updatesCommand, aptPolicyCommand, aptSimulationCommand, dockerCommand, composeFilesCommand, pythonInventoryCommand:
			return strings.Replace(command, `[ "$(id -u)" -gt 0 ] || exit 1`, `[ "$(id -u)" -eq 0 ] || exit 1`, 1)
		}
	}
	return command
}

func (s SSH) baseArguments() []string {
	args := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "NoHostAuthenticationForLocalhost=no",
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
	}
	if s.ConfigFile != "" {
		args = append(args, "-F", s.ConfigFile)
	}
	return args
}

func (s SSH) arguments(binary, destination, bastion, command string, hasInput bool) []string {
	stdinNull := "yes"
	if hasInput {
		stdinNull = "no"
	}
	args := append(s.baseArguments(), "-o", "StdinNull="+stdinNull, "-o", "SessionType=default")
	user, host := target.SplitDestination(destination)
	if user != "" {
		args = append(args, "-l", user)
	}
	proxy := "none"
	if bastion != "" {
		jump := append([]string{binary}, s.baseArguments()...)
		jump = append(jump, "-o", "ProxyCommand=none", "-o", "SessionType=none")
		jumpUser, jumpHost := target.SplitDestination(bastion)
		if jumpUser != "" {
			jump = append(jump, "-l", jumpUser)
		}
		for i, arg := range jump {
			jump[i] = quoteProxyArgument(arg)
		}
		proxy = strings.Join(jump, " ") + " -W '[%h]:%p' -- " + quoteProxyArgument(jumpHost)
	}
	return append(args, "-o", "ProxyCommand="+proxy, "--", host, command)
}

func quoteProxyArgument(value string) string {
	value = strings.ReplaceAll(value, "%", "%%")
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

type limitedBuffer struct {
	buffer   bytes.Buffer
	exceeded bool
	overflow func()
	limit    int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = outputLimit
	}
	room := limit - b.buffer.Len()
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
