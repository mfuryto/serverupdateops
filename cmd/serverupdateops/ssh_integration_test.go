package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/discovery"
)

func TestOpenSSHDiscovery(t *testing.T) {
	if os.Getenv("SERVERUPDATEOPS_TEST_OPENSSH") != "1" {
		t.Skip("set SERVERUPDATEOPS_TEST_OPENSSH=1 for the loopback OpenSSH fixture")
	}
	if os.Geteuid() == 0 {
		t.Fatal("run the OpenSSH fixture as an unprivileged user")
	}
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		sshd = "/usr/sbin/sshd"
		if _, err := os.Stat(sshd); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	write := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := func(name string) (string, string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if output, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
			t.Fatalf("generate fixture key: %v: %s", err, output)
		}
		public, err := os.ReadFile(path + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(string(public))
		return path, strings.Join(fields[:2], " ")
	}
	hostKey, hostPublic := key("server")
	_, unrelatedPublic := key("other-server")
	clientKey, clientPublic := key("client")
	badKey, _ := key("other-client")
	authorized := write("authorized_keys", "restrict "+clientPublic+"\n")
	script := write("facts.sh", `#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
  *'serverupdateops-facts-v1'*'uname -m'*'/proc/uptime'*) ;;
  *) exit 77 ;;
esac
case "$SSH_CONNECTION" in
  ::1*) os=debian; version=12 ;;
  *) os=ubuntu; version=24.04 ;;
esac
printf 'serverupdateops-facts-v1\nx86_64\n6.8.0-generic\n42.00\nyes\nyes\nno\nno\nID=%s\nVERSION_ID="%s"\n' "$os" "$version"
`)
	serverConfig := write("sshd_config", fmt.Sprintf(`HostKey %s
AuthorizedKeysFile %s
StrictModes no
UsePAM no
LogLevel VERBOSE
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
DisableForwarding yes
PermitTTY no
PermitUserRC no
AllowUsers %s
ForceCommand /bin/sh %s
`, hostKey, authorized, current.Username, script))
	if output, err := exec.Command(sshd, "-t", "-f", serverConfig).CombinedOutput(); err != nil {
		t.Fatalf("fixture sshd configuration: %v: %s", err, output)
	}
	for _, tc := range []struct {
		network, address, expected string
	}{
		{"tcp4", "127.0.0.1", "ubuntu"},
		{"tcp6", "::1", "debian"},
	} {
		t.Run(tc.network, func(t *testing.T) {
			listener, err := net.ListenTCP(tc.network, &net.TCPAddr{IP: net.ParseIP(tc.address)})
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			serverCtx, cancel := context.WithCancel(context.Background())
			var workers sync.WaitGroup
			workers.Go(func() {
				for {
					conn, err := listener.AcceptTCP()
					if err != nil {
						return
					}
					workers.Go(func() {
						defer conn.Close()
						file, err := conn.File()
						if err != nil {
							t.Error(err)
							return
						}
						defer file.Close()
						cmd := exec.CommandContext(serverCtx, sshd, "-i", "-e", "-f", serverConfig)
						cmd.Stdin, cmd.Stdout = file, file
						var log bytes.Buffer
						cmd.Stderr = &log
						if err := cmd.Run(); err != nil && serverCtx.Err() == nil {
							t.Logf("fixture sshd session: %v: %s", err, &log)
						}
					})
				}
			})
			t.Cleanup(func() {
				listener.Close()
				cancel()
				workers.Wait()
			})
			clientConfig := func(identity, known string) discovery.SSH {
				path := write("ssh_config", fmt.Sprintf(`Host *
  Port %d
  User %s
  IdentityFile %s
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile %s
  GlobalKnownHostsFile /dev/null
`, port, current.Username, identity, known))
				return discovery.SSH{ConfigFile: path}
			}
			hostEntry := fmt.Sprintf("[%s]:%d", tc.address, port)
			trusted := write("known_hosts", hostEntry+" "+hostPublic+"\n")
			wrong := write("wrong_hosts", hostEntry+" "+unrelatedPublic+"\n")
			empty := write("empty_hosts", "")
			call := func(ssh discovery.SSH, status int, args ...string) string {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				var stdout, stderr bytes.Buffer
				if code := runInventory(ctx, args, &stdout, &stderr, ssh); code != status {
					t.Fatalf("%q: got status %d, want %d\nstdout: %s\nstderr: %s", args, code, status, &stdout, &stderr)
				}
				return stdout.String() + stderr.String()
			}
			call(discovery.SSH{}, 0, "add", tc.network, tc.address)
			got := call(clientConfig(clientKey, trusted), 0, "discover", tc.network)
			if !strings.Contains(got, `"os_id":"`+tc.expected+`"`) || !strings.Contains(got, `"uptime_seconds":42`) {
				t.Fatalf("unexpected discovery output: %s", got)
			}
			for _, failure := range []struct{ key, known, diagnostic string }{
				{clientKey, wrong, "SSH host key changed"},
				{clientKey, empty, "SSH host key could not be verified"},
				{badKey, trusted, "SSH authentication failed"},
			} {
				got := call(clientConfig(failure.key, failure.known), 1, "discover", tc.network)
				if !strings.Contains(got, failure.diagnostic) {
					t.Errorf("want %q, got %q", failure.diagnostic, got)
				}
			}
			listener.Close()
			got = call(clientConfig(clientKey, trusted), 1, "discover", tc.network)
			if !strings.Contains(got, "SSH target unreachable") {
				t.Errorf("unexpected connection failure: %s", got)
			}
		})
	}
}
