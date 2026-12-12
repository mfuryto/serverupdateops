package discovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleFacts = "serverupdateops-facts-v1\nx86_64\n6.8.0-generic\n42.00\nyes\nyes\nno\nno\nID=ubuntu\nVERSION_ID=\"24.04\"\n"

func TestFactsRejectUnsafeFields(t *testing.T) {
	for _, data := range []string{
		strings.Replace(sampleFacts, "6.8.0-generic", "\x1b[31m", 1),
		strings.Replace(sampleFacts, "ubuntu", "ubuntu\x1b[31m", 1),
		strings.Replace(sampleFacts, "42.00", "NaN", 1),
		strings.Replace(sampleFacts, "yes", "unknown", 1),
		sampleFacts + "ID=debian\n",
		sampleFacts[:64],
	} {
		if _, err := parseFacts(data); !errors.Is(err, ErrFacts) {
			t.Fatalf("accepted unsafe or incomplete evidence: %q", data)
		}
	}
}

func TestSSHProcessBoundaries(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	path := filepath.Join(dir, "ssh")
	for _, tc := range []struct {
		name, destination, script string
		want                      error
	}{
		{"output", "test-host", "while :; do printf '%01024d' 1; done", ErrOutput},
		{"stderr", "test-host", "while :; do printf '%01024d' 1 >&2; done", ErrOutput},
		{"timeout", "test-host", "exec /bin/sleep 5", ErrTimeout},
		{"invalid facts", "test-host", "printf '\\033[31mSECRET-CANARY'", ErrFacts},
		{"remote exit", "test-host", "printf 'Permission denied (publickey). SECRET-CANARY' >&2; exit 1", ErrTransport},
		{"injected option", "-oProxyCommand=canary", "exit 0", nil},
		{"injected shell", "test$(canary)", "exit 0", nil},
		{"injected destination after user", "test@-oProxyCommand=canary", "exit 0", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			deadline := 3 * time.Second
			if tc.want == ErrTimeout {
				deadline = 100 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), deadline)
			defer cancel()
			start := time.Now()
			_, err := (SSH{}).Discover(ctx, tc.destination, "")
			if err == nil || strings.Contains(err.Error(), "SECRET-CANARY") ||
				(tc.want != nil && !errors.Is(err, tc.want)) ||
				(tc.want == nil && !strings.Contains(err.Error(), "destination must be")) {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.want == ErrTimeout && time.Since(start) > time.Second {
				t.Fatal("SSH process did not stop promptly")
			}
		})
	}
}

func TestSSHSeparatesExplicitLogins(t *testing.T) {
	args := (SSH{}).arguments("/usr/bin/ssh", "operator@2001:db8::4", "relay@jump-lab", "fixed command", false)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-l operator -o ProxyCommand=") ||
		!strings.Contains(joined, "'-l' 'relay' -W '[%h]:%p' -- 'jump-lab'") ||
		args[len(args)-3] != "--" || args[len(args)-2] != "2001:db8::4" {
		t.Fatalf("unexpected SSH arguments: %v", args)
	}
}

func FuzzFacts(f *testing.F) {
	f.Add(sampleFacts)
	f.Add("\x1b[31m")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > outputLimit {
			return
		}
		facts, err := parseFacts(data)
		if err == nil && (!factToken.MatchString(facts.OSID) || !factToken.MatchString(facts.Architecture)) {
			t.Fatal("unvalidated evidence escaped parser")
		}
	})
}

func TestDiscoverReadsOptionalReleaseCodename(t *testing.T) {
	got, err := parseFacts(sampleFacts + "VERSION_CODENAME=\"noble\"\n")
	if err != nil || got.OSID != "ubuntu" || got.OSVersion != "24.04" || got.OSCodename != "noble" {
		t.Fatalf("wrong detected release: %+v (%v)", got, err)
	}
	empty, err := parseFacts(sampleFacts + "VERSION_CODENAME=\"\"\n")
	if err != nil || empty.OSCodename != "" {
		t.Fatalf("empty optional codename: %+v (%v)", empty, err)
	}
	for _, suffix := range []string{"VERSION_CODENAME=../bad\n", "VERSION_CODENAME=noble\nVERSION_CODENAME=jammy\n"} {
		if _, err := parseFacts(sampleFacts + suffix); !errors.Is(err, ErrFacts) {
			t.Fatalf("accepted invalid codename evidence %q: %v", suffix, err)
		}
	}
}

func TestRootProbeRequiresExplicitLoginAndClosedCommand(t *testing.T) {
	rootProbe := rootReadOnlyProbe("root@fixture", factsCommand)
	if rootProbe == factsCommand || !strings.Contains(rootProbe, `[ "$(id -u)" -eq 0 ] || exit 1`) {
		t.Fatalf("explicit root login did not enable the read-only probe")
	}
	for _, destination := range []string{"fixture", "probe@fixture"} {
		if rootReadOnlyProbe(destination, factsCommand) != factsCommand {
			t.Fatalf("probe guard changed for %q", destination)
		}
	}
	if rootReadOnlyProbe("root@fixture", composeTransactionCommand) != composeTransactionCommand {
		t.Fatal("root selection removed a guard from a legacy write command")
	}
}
