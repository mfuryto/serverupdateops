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

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/ui"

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
	jumpKey, unrelatedPublic := key("other-server")
	clientKey, clientPublic := key("client")
	badKey, _ := key("other-client")
	authorized := write("authorized_keys", "restrict "+clientPublic+"\n")
	script := write("facts.sh", `#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
  true) exit 0 ;;
  *'serverupdateops-linux-baseline-v1'*'/proc/sys/fs/protected_hardlinks'*)
    printf 'serverupdateops-linux-baseline-v1\nfs.protected_hardlinks\t1\nfs.protected_symlinks\t0\nkernel.dmesg_restrict\tpermission_denied\nend\n'
    exit 0
    ;;
  *'serverupdateops-compose-v1'*'sha256sum'*)
    IFS= read -r dir
    IFS= read -r file
    [ "$dir" = /srv/synthetic ] && [ "$file" = /srv/synthetic/compose.yml ] || exit 78
    printf 'serverupdateops-compose-v1\n%s\n%064d\t%s\nend\n' "$dir" 1 "$file"
    exit 0
    ;;
  *'serverupdateops-docker-v1'*'container inspect'*)
    id=$(printf '%064d' 1)
    image=$(printf '%064d' 2)
    printf 'serverupdateops-docker-v1\n'
    printf 'runtime\t{"client_version":"29.0.0","engine_version":"29.0.0","api_version":"1.52","os":"linux","architecture":"amd64"}\n'
    printf 'container\t{"id":"%s","name":"/synthetic-web-1","image_reference":"example.invalid/web:latest","image_id":"sha256:%s","state":"running","health":"healthy","restart_policy":"no","compose_project":"synthetic","compose_service":"web"}\n' "$id" "$image"
    printf 'image\t{"id":"sha256:%s","os":"linux","architecture":"amd64","variant":"","repo_digests":[]}\nend\n' "$image"
    exit 0
    ;;
  *'apt-cache'*'serverupdateops-apt-v2'*)
    IFS= read -r selector
    [ "$selector" = "synthetic:amd64" ] || exit 78
    printf 'serverupdateops-apt-v2\namd64\nsynthetic\tamd64\t1.0-1\thi \nnewer\n'
    printf 'synthetic:\n  Installed: 1.0-1\n  Candidate: 1.1-1\n  Version table:\n'
    printf '     1.1-1 500\n        500 https://fixture:SECRET-CANARY@example.invalid stable/main amd64 Packages\n'
    printf ' *** 1.0-1 100\n        100 /var/lib/dpkg/status\n'
    printf 'serverupdateops-release\nID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n'
    printf 'serverupdateops-indexes\nhttps://fixture:SECRET-CANARY@example.invalid stable/main amd64 Packages|Ubuntu|Ubuntu|noble-security|noble|main|amd64|yes|%s|\n' "$(date -uR)"
    printf 'serverupdateops-readiness\nno_issues_reported|12345|12345|not_observed|not_observed|not_observed\nserverupdateops-end\n'

    exit 0
    ;;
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
			listener := startFixtureSSH(t, sshd, tc.network, tc.address, serverConfig)
			port := listener.Addr().(*net.TCPAddr).Port
			clientConfig := func(identity, known, extra string) discovery.SSH {
				path := write("ssh_config", extra+fmt.Sprintf(`Host *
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
				if code := runInventory(ctx, args, strings.NewReader(""), &stdout, &stderr, ssh); code != status {
					t.Fatalf("%q: got status %d, want %d\nstdout: %s\nstderr: %s", args, code, status, &stdout, &stderr)
				}
				return stdout.String() + stderr.String()
			}
			call(discovery.SSH{}, 0, "add", tc.network, tc.address)
			got := call(clientConfig(clientKey, trusted, ""), 0, "discover", tc.network)
			if !strings.Contains(got, `"os_id":"`+tc.expected+`"`) || !strings.Contains(got, `"uptime_seconds":42`) {
				t.Fatalf("unexpected discovery output: %s", got)
			}
			if pinned, err := clientConfig(clientKey, trusted, "").KnownHostKey(t.Context(), tc.address, ""); err != nil || pinned != hostPublic {
				t.Fatalf("reuse trusted SSH key on a nonstandard port: %q (%v)", pinned, err)
			}
			revoked := write("revoked_hosts", hostEntry+" "+hostPublic+"\n@revoked "+hostEntry+" "+hostPublic+"\n")
			for _, file := range []string{wrong, empty, revoked} {
				if pinned, err := clientConfig(clientKey, file, "").KnownHostKey(t.Context(), tc.address, ""); err == nil || pinned != "" {
					t.Fatalf("reused a key from %s: %q (%v)", filepath.Base(file), pinned, err)
				}
			}
			custom := clientConfig(clientKey, trusted, "KnownHostsCommand /bin/true\n")
			if pinned, err := custom.KnownHostKey(t.Context(), tc.address, ""); err == nil || pinned != "" {
				t.Fatalf("overrode a custom known-hosts trust provider: %q (%v)", pinned, err)
			}
			for _, failure := range []struct{ key, known, diagnostic string }{
				{clientKey, wrong, "SSH host key changed"},
				{clientKey, empty, "SSH host key could not be verified"},
				{badKey, trusted, "SSH authentication failed"},
			} {
				got := call(clientConfig(failure.key, failure.known, ""), 1, "discover", tc.network)
				if !strings.Contains(got, failure.diagnostic) {
					t.Errorf("want %q, got %q", failure.diagnostic, got)
				}
			}
			if tc.network == "tcp4" {
				serverConfig := write("jump_sshd_config", fmt.Sprintf(`HostKey %s
AuthorizedKeysFile %s
StrictModes no
UsePAM no
AuthenticationMethods publickey
AllowUsers %s
AllowTcpForwarding local
PermitOpen 127.0.0.1:%d
MaxSessions 0
`, jumpKey, write("jump_authorized", "restrict,port-forwarding "+clientPublic+"\n"), current.Username, port))
				jump := startFixtureSSH(t, sshd, "tcp4", "127.0.0.1", serverConfig)
				extra := fmt.Sprintf(`Host synthetic-jump
  HostName 127.0.0.1
  HostKeyAlias synthetic-jump
  Port %d
  StrictHostKeyChecking no
`, jump.Addr().(*net.TCPAddr).Port)
				call(discovery.SSH{}, 0, "add", "--bastion", "synthetic-jump", "via-jump", tc.address)
				both := write("route_hosts", hostEntry+" "+hostPublic+"\nsynthetic-jump "+unrelatedPublic+"\n")
				if output, err := exec.Command("ssh-keygen", "-H", "-f", both).CombinedOutput(); err != nil {
					t.Fatalf("hash fixture known_hosts: %v: %s", err, output)
				}
				if pinned, err := clientConfig(clientKey, both, extra).KnownHostKey(t.Context(), tc.address, "synthetic-jump"); err != nil || pinned != hostPublic {
					t.Fatalf("reuse target key from hashed known_hosts through a bastion: %q (%v)", pinned, err)
				}
				if result := call(clientConfig(clientKey, both, extra), 0, "discover", "via-jump"); !strings.Contains(result, `"os_id":"ubuntu"`) {
					t.Fatalf("unexpected routed result: %s", result)
				}
				if result := call(clientConfig(clientKey, trusted, extra), 1, "discover", "via-jump"); !strings.Contains(result, "SSH host key could not be verified") {
					t.Fatalf("unexpected untrusted bastion result: %s", result)
				}
				var dockerOutput, dockerErrors bytes.Buffer
				if code := runDocker(context.Background(), []string{"inventory", "via-jump"},
					&dockerOutput, &dockerErrors, clientConfig(clientKey, both, extra)); code != 0 {
					t.Fatalf("routed Docker inventory failed: %s", &dockerErrors)
				}
				if output := dockerOutput.String(); !strings.Contains(output, `"compose_project":"synthetic"`) ||
					!strings.Contains(output, `"host_id":"via-jump"`) {
					t.Fatalf("unexpected Docker inventory: %s", output)
				}
				var composeOutput, composeErrors bytes.Buffer
				if code := runCompose(context.Background(), []string{"register", "via-jump", "synthetic", "/srv/synthetic", "/srv/synthetic/compose.yml"},
					&composeOutput, &composeErrors, clientConfig(clientKey, both, extra)); code != 0 {
					t.Fatalf("routed Compose registration failed: %s", &composeErrors)
				}
				if output := composeOutput.String(); !strings.Contains(output, `"directory":"/srv/synthetic"`) ||
					!strings.Contains(output, `"host_id":"via-jump"`) {
					t.Fatalf("unexpected Compose registration: %s", output)
				}
				var aptOutput, aptErrors bytes.Buffer
				if code := runAPT(context.Background(), []string{"assess", "via-jump", "synthetic:amd64"},
					&aptOutput, &aptErrors, clientConfig(clientKey, both, extra)); code != 0 {
					t.Fatalf("routed APT assessment failed: %s", &aptErrors)
				}
				if output := aptOutput.String(); !strings.Contains(output, `"candidate":"1.1-1"`) ||
					!strings.Contains(output, `"held":true`) || !strings.Contains(output, `"security_update_candidate":true`) || strings.Contains(output, "SECRET-CANARY") {
					t.Fatalf("unexpected APT output: %s", output)
				}
				a, err := app.FromEnvironment()
				if err != nil {
					t.Fatal(err)
				}
				if err := a.InitConfig(); err != nil {
					t.Fatal(err)
				}
				if err := a.InitState(); err != nil {
					t.Fatal(err)
				}
				var view bytes.Buffer
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				input := strings.NewReader("d missing\nd via-jump\nq\n")
				if err := ui.Run(ctx, a, clientConfig(clientKey, both, extra), input, &view); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(view.String(), "via synthetic-jump") ||
					!strings.Contains(view.String(), `"os_id": "ubuntu"`) ||
					!strings.Contains(view.String(), "host ID is not registered") {
					t.Fatalf("unexpected TUI view: %s", &view)
				}
				t.Run("central-lab", func(t *testing.T) {
					testCentralLabSSH(t, clientConfig(clientKey, both, extra), "via-jump")
				})
				badTarget := write("jump_only_hosts", "synthetic-jump "+unrelatedPublic+"\n")
				if result := call(clientConfig(clientKey, badTarget, extra), 1, "discover", "via-jump"); !strings.Contains(result, "SSH host key could not be verified") {
					t.Fatalf("unexpected untrusted target result: %s", result)
				}
			}
			listener.Close()
			got = call(clientConfig(clientKey, trusted, ""), 1, "discover", tc.network)
			if !strings.Contains(got, "SSH target unreachable") {
				t.Errorf("unexpected connection failure: %s", got)
			}
		})
	}
}

func startFixtureSSH(t *testing.T, sshd, network, address, serverConfig string) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP(network, &net.TCPAddr{IP: net.ParseIP(address)})
	if err != nil {
		t.Fatal(err)
	}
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

	return listener
}
