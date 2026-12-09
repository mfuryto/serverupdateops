package discovery

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

func TestSSHAskpassOneUseAndRouteBinding(t *testing.T) {
	password := []byte("synthetic pass with spaces")
	ctx := WithPasswords(t.Context(), []Password{{
		Destination: "operator@fixture", Bastion: "jump", SSH: password,
	}})
	if got := routePassword(ctx, "operator@fixture", "jump"); !bytes.Equal(got.SSH, password) {
		t.Fatal("exact route did not receive its credential")
	}
	for _, route := range [][2]string{{"other@fixture", "jump"}, {"operator@fixture", ""}} {
		if got := routePassword(ctx, route[0], route[1]); len(got.SSH) != 0 {
			t.Fatal("credential escaped its route")
		}
	}
	env, stop, err := serveSSHPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, item := range env {
		key, value, _ := strings.Cut(item, "=")
		if strings.Contains(value, string(password)) {
			t.Fatal("secret leaked through the child environment")
		}
		t.Setenv(key, value)
	}
	var out bytes.Buffer
	handled, ok := SSHAskpass([]string{"Trust this host?"}, &out)
	if !handled || ok || out.Len() != 0 {
		t.Fatal("responded to an SSH host-key prompt")
	}
	handled, ok = SSHAskpass([]string{"operator@fixture's password: "}, &out)
	if !handled || !ok || out.String() != string(password)+"\n" {
		t.Fatal("expected an exact password response")
	}
	stop()
	out.Reset()
	if _, ok := SSHAskpass([]string{"operator@fixture's password: "}, &out); ok || out.Len() != 0 {
		t.Fatal("password was available after cleanup")
	}
}

func TestSudoPasswordIsSentOnlyForTheExactPrompt(t *testing.T) {
	const prompt = "serverupdateops-sudo-fixture:"
	const password = "synthetic sudo pass"
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		name, script string
		wantErr      error
	}{
		{
			name: "prompt before helper is ready",
			script: "printf 'serverupdateops-sudo-' >&2; printf 'fixture:' >&2\n" +
				"IFS= read -r secret && [ \"$secret\" = 'synthetic sudo pass' ] || exit 1\n" +
				"printf '%s\\n' SERVERUPDATEOPS_APT_HELPER_READY_1 >&2\n",
		},
		{
			name:   "NOPASSWD helper receives only transaction",
			script: "printf '%s\\n' SERVERUPDATEOPS_APT_HELPER_READY_1 >&2\n",
		},
		{
			name: "repeated prompt aborts before request",
			script: "printf '%s' serverupdateops-sudo-fixture: >&2\n" +
				"IFS= read -r secret || exit 1\n" +
				"printf '%s' serverupdateops-sudo-fixture: >&2\n" +
				"IFS= read -r request && printf 'unexpected request'\nexit 1\n",
			wantErr: ErrSudoAuth,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := "#!/bin/sh\n" + tc.script +
				"IFS= read -r request && [ \"$request\" = '{\"query\":true}' ] || exit 1\n" +
				"printf '%s' 'request accepted'\n"
			if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			ctx := WithPasswords(t.Context(), []Password{{Destination: "fixture", Sudo: []byte(password)}})
			exchange := &sudoExchange{prompt: []byte(prompt), events: make(chan bool, 4)}
			ssh := SSH{ReadTimeout: 2 * time.Second}
			out, err := ssh.runSSH(ctx, "fixture", "", rolloutwire.HelperPath, "{\"query\":true}\n", outputLimit, exchange)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && out != "request accepted") ||
				(tc.wantErr != nil && out != "") {
				t.Fatalf("unexpected exchange result: %q (%v)", out, err)
			}
		})
	}
}
