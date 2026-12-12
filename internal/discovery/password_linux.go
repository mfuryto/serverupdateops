package discovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

type passwordKey struct{}

// Password identifies credentials for one exact SSH route in an operation.
type Password struct {
	Destination, Bastion string
	HostKey              string
	SSH, Sudo            []byte
}

func WithPasswords(ctx context.Context, passwords []Password) context.Context {
	if len(passwords) == 0 {
		return ctx
	}
	return context.WithValue(ctx, passwordKey{}, passwords)
}

func routePassword(ctx context.Context, destination, bastion string) Password {
	passwords, _ := ctx.Value(passwordKey{}).([]Password)
	for _, p := range passwords {
		if p.Destination == destination && p.Bastion == bastion {
			return p
		}
	}
	return Password{}
}

const askpassSocket = "SERVERUPDATEOPS_ASKPASS_SOCKET"

// SSHAskpass is the OpenSSH subprocess entry point. The password travels
// through a one-use, same-user socket and never appears in arguments or env.
func SSHAskpass(args []string, output io.Writer) (handled, success bool) {
	address := os.Getenv(askpassSocket)
	if address == "" {
		return false, false
	}
	if !strings.HasPrefix(address, "@serverupdateops-") || len(args) != 1 ||
		!strings.HasSuffix(args[0], "'s password: ") || os.Getenv("SSH_ASKPASS_PROMPT") != "" {
		return true, false
	}
	conn, err := net.DialTimeout("unix", address, time.Second)
	if err != nil {
		return true, false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	n, err := io.Copy(output, io.LimitReader(conn, 513))
	return true, err == nil && n > 1
}

func serveSSHPassword(password []byte) ([]string, func(), error) {
	address := "@serverupdateops-" + hex.EncodeToString(randomChallenge())
	socket, err := net.ListenUnix("unix", &net.UnixAddr{Name: address, Net: "unix"})
	if err != nil {
		return nil, nil, ErrTransport
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := socket.AcceptUnix()
			if err != nil {
				return
			}
			if sameUser(conn) {
				conn.SetWriteDeadline(time.Now().Add(time.Second))
				_, err := conn.Write(password)
				if err == nil {
					_, _ = conn.Write([]byte{'\n'})
				}
				conn.Close()
				return
			}
			conn.Close()
		}
	}()
	stop := func() {
		socket.Close()
		<-done
	}
	// /proc resolves the running executable even if an upgrade replaced it.
	executable := "/proc/" + strconv.Itoa(os.Getpid()) + "/exe"
	return []string{
		"SSH_ASKPASS=" + executable, "SSH_ASKPASS_REQUIRE=force",
		"SSH_ASKPASS_PROMPT=", askpassSocket + "=" + address,
	}, stop, nil
}

func sameUser(conn *net.UnixConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var peer *syscall.Ucred
	err = raw.Control(func(fd uintptr) {
		peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	return err == nil && peer != nil && peer.Uid == uint32(os.Geteuid())
}

func randomChallenge() []byte {
	value := make([]byte, 16)
	rand.Read(value)
	return value
}

var ErrSudoAuth = errors.New("sudo authentication or APT helper handshake failed")

// sudoExchange waits for sudo's exact prompt and the root helper's readiness
// message. It never sends the password to a NOPASSWD helper or feeds a rollout
// request to sudo as a password attempt.
type sudoExchange struct {
	prompt []byte
	tail   []byte
	events chan bool // true for readiness, false for a sudo prompt
}

func (s *sudoExchange) Write(p []byte) (int, error) {
	const maxMarker = 128
	data := append(s.tail, p...)
	for {
		prompt := bytes.Index(data, s.prompt)
		ready := bytes.Index(data, []byte(rolloutwire.HelperReady))
		if prompt < 0 && ready < 0 {
			break
		}
		event := ready >= 0 && (prompt < 0 || ready < prompt)
		select {
		case s.events <- event:
		default:
		}
		if event {
			data = data[ready+len(rolloutwire.HelperReady):]
		} else {
			data = data[prompt+len(s.prompt):]
		}
	}
	s.tail = append(s.tail[:0], data[max(0, len(data)-maxMarker):]...)
	return len(p), nil
}

func (s *sudoExchange) authenticate(ctx context.Context, input io.WriteCloser, password []byte, request string) error {
	defer input.Close()
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	sent := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return ErrSudoAuth
		case ready := <-s.events:
			if ready {
				_, err := io.WriteString(input, request)
				return err
			}
			if sent {
				return ErrSudoAuth
			}
			sent = true
			if _, err := input.Write(password); err != nil {
				return err
			}
			if _, err := io.WriteString(input, "\n"); err != nil {
				return err
			}
			if request == "" {
				return nil
			}
		}
	}
}
