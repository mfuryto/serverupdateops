package webui

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/local"
)

func TestRememberedSignInSurvivesCodeRotationAndCanBeRevoked(t *testing.T) {
	d, _ := newFixture(t)
	d.sessionStore = d.app.StateDir

	w := httptest.NewRecorder()
	d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/browser-session", `{"remember":true}`))
	var session struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil || w.Code != http.StatusOK || len(session.Token) != 64 {
		t.Fatalf("remember sign-in returned HTTP %d", w.Code)
	}
	if err := d.sessionStore.WithLock(false, func(tx local.Tx) error {
		data, err := tx.Read(browserSessionFile)
		if bytes.Contains(data, []byte(session.Token)) || !bytes.Contains(data, []byte(tokenDigest(session.Token))) {
			t.Fatal("expected only the session digest on disk")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	d.code = "rotated-access-code"
	check := func(method, path, body, origin string) *httptest.ResponseRecorder {
		t.Helper()
		r := authenticatedRequest(method, path, body)
		r.Header.Set("Authorization", "Bearer "+session.Token)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		method, path, body, origin string
		status                     int
	}{
		{http.MethodGet, "/api/inventory", "", "", http.StatusOK},
		{http.MethodPost, "/api/browser-session", `{"remember":false}`, "http://127.0.0.1:19001", http.StatusForbidden},
		{http.MethodPost, "/api/browser-session", `{"remember":true}`, "", http.StatusUnauthorized},
		{http.MethodPost, "/api/browser-session", `{"remember":false}`, "", http.StatusOK},
		{http.MethodGet, "/api/inventory", "", "", http.StatusUnauthorized},
	} {
		if w := check(tc.method, tc.path, tc.body, tc.origin); w.Code != tc.status {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.status)
		}
	}
	if err := d.sessionStore.WithLock(true, func(tx local.Tx) error {
		data, _ := json.Marshal(browserSession{Digest: tokenDigest(session.Token), Expires: time.Now().Add(-time.Minute)})
		return tx.Replace(browserSessionFile, data)
	}); err != nil {
		t.Fatal(err)
	}
	if w := check(http.MethodGet, "/api/inventory", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expired session returned %d", w.Code)
	}
}

type fixtureKeyring map[string][]byte

func (f fixtureKeyring) read(_ context.Context, scope string) ([]byte, error) {
	value, ok := f[scope]
	if !ok {
		return nil, errSavedPassword
	}
	return bytes.Clone(value), nil
}

func (f fixtureKeyring) write(_ context.Context, scope string, value []byte) error {
	f[scope] = bytes.Clone(value)
	return nil
}

func (f fixtureKeyring) forget(_ context.Context, scope string) error {
	delete(f, scope)
	return nil
}

func TestSavedPasswordsStayInKeyringAndBindToVerifiedRoute(t *testing.T) {
	d, _ := newFixture(t)
	d.keyring = fixtureKeyring{}
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), bytes.Repeat([]byte("a"), 32)...))
	host := app.Host{ID: "server", Destination: "operator@fixture-target", Bastion: "fixture-jump", HostKey: key}
	if err := d.app.AddHost(host); err != nil {
		t.Fatal(err)
	}
	route := `"host_id":"server","destination":"operator@fixture-target","bastion":"fixture-jump"`
	update := func(payload string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		d.ServeHTTP(w, authenticatedRequest(http.MethodPost, "/api/inventory/passwords", "{"+route+","+payload+"}"))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "fixture-secret") {
			t.Fatalf("credential update returned HTTP %d", w.Code)
		}
		return w
	}
	update(`"ssh_password":" fixture-secret-ssh "`)
	update(`"sudo_password":"fixture-secret-sudo","verification_ssh_password":"fixture-verification-only"`)
	wrongKey := httptest.NewRecorder()
	d.ServeHTTP(wrongKey, authenticatedRequest(http.MethodPost, "/api/inventory/passwords",
		"{"+route+`,"sudo_password":"unreviewed","reviewed_host_key":""}`))
	if wrongKey.Code != http.StatusConflict {
		t.Fatalf("changed configured key returned HTTP %d", wrongKey.Code)
	}
	status := d.savedPasswordStatus([]app.Host{host, {ID: "other"}})
	if status[host.ID] != (savedRoles{SSH: true, Sudo: true}) || len(status) != 1 {
		t.Fatal("expected just the credential status for the registered route")
	}
	if err := d.credentialStore().WithLock(false, func(tx local.Tx) error {
		data, err := tx.Read("credential-" + d.passwordScope(host) + ".json")
		if bytes.Contains(data, []byte("fixture-secret")) {
			t.Fatal("password leaked to local state")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	input := operationPasswords{Credentials: []submittedPassword{{
		HostID: host.ID, Destination: host.Destination, Bastion: host.Bastion, SavedSSH: true, SavedSudo: true,
	}}}
	w := httptest.NewRecorder()
	passwords, ok := d.bindPasswords(t.Context(), w, &input, true, true)
	defer clearPasswords(passwords)
	if !ok || len(passwords) != 1 || passwords[0].HostKey != key ||
		string(passwords[0].SSH) != " fixture-secret-ssh " || string(passwords[0].Sudo) != "fixture-secret-sudo" {
		t.Fatal("the verified route did not receive both passwords")
	}
	modified := host
	modified.Destination = "operator@changed"
	if _, err := d.readSavedPassword(t.Context(), modified, submittedPassword{SavedSSH: true}); err == nil {
		t.Fatal("a different route received a saved password")
	}
	update(`"forget":true`)
	if len(d.keyring.(fixtureKeyring)) != 0 || len(d.savedPasswordStatus([]app.Host{host})) != 0 {
		t.Fatal("saved passwords were not removed")
	}
}
