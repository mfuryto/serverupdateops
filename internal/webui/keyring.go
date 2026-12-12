package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/mfuryto/serverupdateops/internal/app"
	"github.com/mfuryto/serverupdateops/internal/discovery"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
	"github.com/mfuryto/serverupdateops/internal/target"
)

var errKeyring = errors.New("The Linux keyring is unavailable or locked. Unlock the desktop keyring and try again.")
var errSavedPassword = errors.New("The saved password is unavailable. Update it in Edit server or forget the saved passwords.")

type credentialKeyring interface {
	read(context.Context, string) ([]byte, error)
	write(context.Context, string, []byte) error
	forget(context.Context, string) error
}

type desktopKeyring struct{}

func (desktopKeyring) read(ctx context.Context, scope string) ([]byte, error) {
	return keyringCommand(ctx, "lookup", scope, nil)
}

func (desktopKeyring) write(ctx context.Context, scope string, value []byte) error {
	_, err := keyringCommand(ctx, "store", scope, value)
	return err
}

func (desktopKeyring) forget(ctx context.Context, scope string) error {
	// The lookup unlocks the matching item. The clear operation only deletes
	// unlocked items.
	value, err := keyringCommand(ctx, "lookup", scope, nil)
	clear(value)
	if errors.Is(err, errSavedPassword) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = keyringCommand(ctx, "clear", scope, nil)
	return err
}

func keyringCommand(ctx context.Context, action, scope string, value []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	args := []string{action}
	if action == "store" {
		args = append(args, "--label=ServerUpdateOps server passwords")
	}
	args = append(args, "application", "ServerUpdateOps", "scope", scope)
	program, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, errors.New("Saving passwords requires secret-tool and a Linux desktop keyring.")
	}
	command := exec.CommandContext(ctx, program, args...)
	command.WaitDelay = time.Second
	command.Stdin = bytes.NewReader(value)
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	out, err := command.StdoutPipe()
	if err != nil || command.Start() != nil {
		return nil, errKeyring
	}
	data, readErr := io.ReadAll(io.LimitReader(out, 8193))
	out.Close()
	if runErr := command.Wait(); runErr != nil || readErr != nil || len(data) > 8192 {
		clear(data)
		var exit *exec.ExitError
		if action == "lookup" && ctx.Err() == nil && errors.As(runErr, &exit) && exit.ExitCode() == 1 && diagnostic.Len() == 0 {
			return nil, errSavedPassword
		}
		return nil, errKeyring
	}
	return data, nil
}

type savedRoles struct {
	SSH  bool `json:"ssh"`
	Sudo bool `json:"sudo"`
}

type savedPasswordMetadata struct {
	savedRoles
	HostKey string `json:"host_key"`
}

type keyringPasswords struct {
	SSH  string `json:"ssh"`
	Sudo string `json:"sudo"`
}

func (d *dashboard) passwordScope(host app.Host) string {
	route, _ := json.Marshal([]string{string(d.app.StateDir), host.ID, host.Registration, host.Destination, host.Bastion, host.HostKey})
	return tokenDigest(string(route))
}

func (d *dashboard) credentialStore() local.Store {
	return local.Store(filepath.Join(string(d.app.StateDir), "browser-credentials"))
}

func readPasswordMetadata(tx local.Tx, scope string) (savedPasswordMetadata, error) {
	var record savedPasswordMetadata
	data, err := tx.ReadLimit("credential-"+scope+".json", 512)
	if errors.Is(err, os.ErrNotExist) {
		return record, nil
	}
	if err != nil {
		return record, err
	}
	if json.Unmarshal(data, &record) != nil ||
		((record.SSH || record.Sudo) && rolloutwire.ValidateHostKey(record.HostKey) != nil) {
		return savedPasswordMetadata{}, errSavedPassword
	}
	return record, nil
}

func (d *dashboard) savedPasswordStatus(hosts []app.Host) map[string]savedRoles {
	if d.keyring == nil || d.app.StateDir == "" {
		return nil
	}
	roles := make(map[string]savedRoles)
	_ = d.credentialStore().WithLock(false, func(tx local.Tx) error {
		for _, host := range hosts {
			record, err := readPasswordMetadata(tx, d.passwordScope(host))
			if err == nil && (record.SSH || record.Sudo) {
				roles[host.ID] = record.savedRoles
			}
		}
		return nil
	})
	return roles
}

func (d *dashboard) loadKeyringPasswords(ctx context.Context, scope string) (keyringPasswords, error) {
	var secret keyringPasswords
	data, err := d.keyring.read(ctx, scope)
	defer clear(data)
	if err != nil {
		return secret, err
	}
	if json.Unmarshal(data, &secret) != nil || !validPassword(secret.SSH) || !validPassword(secret.Sudo) {
		return keyringPasswords{}, errSavedPassword
	}
	return secret, nil
}

func (d *dashboard) managePasswords(w http.ResponseWriter, r *http.Request) {
	var input struct {
		submittedPassword
		Forget          bool    `json:"forget"`
		VerifySSH       string  `json:"verification_ssh_password,omitempty"`
		ReviewedHostKey *string `json:"reviewed_host_key,omitempty"`
	}
	if !readJSON(w, r, 8192, &input) {
		return
	}
	if input.SavedSSH || input.SavedSudo || !validPassword(input.SSH) || !validPassword(input.Sudo) || !validPassword(input.VerifySSH) ||
		(input.VerifySSH != "" && (input.Forget || input.Sudo == "" || input.SSH != "")) ||
		(input.Forget == (input.SSH != "" || input.Sudo != "")) {
		http.Error(w, "Enter SSH or sudo passwords to save, or choose to forget the saved passwords.", http.StatusBadRequest)
		return
	}
	if d.keyring == nil || d.app.StateDir == "" {
		http.Error(w, errKeyring.Error(), http.StatusServiceUnavailable)
		return
	}
	select {
	case d.running <- struct{}{}:
		defer func() { <-d.running }()
	default:
		http.Error(w, "Wait for the current operation to finish.", http.StatusTooManyRequests)
		return
	}
	host, err := d.passwordHost(input.submittedPassword)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if input.ReviewedHostKey != nil && host.HostKey != *input.ReviewedHostKey {
		http.Error(w, "The configured SSH host key changed. Refresh and review the server before saving passwords.", http.StatusConflict)
		return
	}
	if input.Sudo != "" && target.ExplicitRoot(host.Destination) {
		http.Error(w, "A direct root SSH login uses its SSH credentials.", http.StatusBadRequest)
		return
	}
	if user, _ := target.SplitDestination(host.Destination); !input.Forget && user == "" {
		http.Error(w, "Save the SSH username in Inventory before saving passwords.", http.StatusBadRequest)
		return
	}
	scope := d.passwordScope(host)
	var roles savedRoles
	err = d.credentialStore().WithLock(true, func(tx local.Tx) error {
		return d.changeSavedPasswords(r.Context(), tx, host, scope, keyringPasswords{SSH: input.SSH, Sudo: input.Sudo}, input.VerifySSH, input.Forget, &roles)
	})
	if err != nil {
		var message publicCredentialError
		if errors.As(err, &message) {
			http.Error(w, message.Error(), http.StatusConflict)
		} else {
			http.Error(w, "The local credential settings could not be updated.", http.StatusInternalServerError)
		}
		return
	}
	writeJSON(w, roles)
}

type publicCredentialError struct{ error }

func (d *dashboard) changeSavedPasswords(ctx context.Context, tx local.Tx, host app.Host, scope string, secret keyringPasswords, verificationSSH string, forget bool, roles *savedRoles) error {
	record, err := readPasswordMetadata(tx, scope)
	if err != nil {
		return err
	}
	if forget {
		if err := d.keyring.forget(ctx, scope); err != nil {
			return publicCredentialError{err}
		}
		return tx.Replace("credential-"+scope+".json", []byte("{}"))
	}

	if (record.SSH && secret.SSH == "") || (record.Sudo && secret.Sudo == "") {
		existing, err := d.loadKeyringPasswords(ctx, scope)
		if err != nil {
			return publicCredentialError{err}
		}
		if secret.SSH == "" {
			secret.SSH = existing.SSH
		}
		if secret.Sudo == "" {
			secret.Sudo = existing.Sudo
		}
	}
	key := record.HostKey
	if key == "" {
		if verificationSSH == "" {
			verificationSSH = secret.SSH
		}
		passwords := []discovery.Password{{Destination: host.Destination, Bastion: host.Bastion, SSH: []byte(verificationSSH)}}
		defer clearPasswords(passwords)
		key, err = app.EffectiveHostKey(discovery.WithPasswords(ctx, passwords), host, d.transport)
		if err != nil || rolloutwire.ValidateHostKey(key) != nil {
			return publicCredentialError{errors.New("Verify the Ed25519 SSH host key and login before saving passwords.")}
		}
	}
	data, err := json.Marshal(secret)
	if err != nil {
		return err
	}
	defer clear(data)
	if err := d.keyring.write(ctx, scope, data); err != nil {
		return publicCredentialError{err}
	}
	*roles = savedRoles{SSH: secret.SSH != "", Sudo: secret.Sudo != ""}
	record = savedPasswordMetadata{savedRoles: *roles, HostKey: key}
	data, err = json.Marshal(record)
	if err != nil {
		return err
	}
	return tx.Replace("credential-"+scope+".json", data)
}

func (d *dashboard) readSavedPassword(ctx context.Context, host app.Host, item submittedPassword) (discovery.Password, error) {
	var result discovery.Password
	if d.keyring == nil || d.app.StateDir == "" {
		return result, errKeyring
	}
	scope := d.passwordScope(host)
	err := d.credentialStore().WithLock(false, func(tx local.Tx) error {
		record, err := readPasswordMetadata(tx, scope)
		if err != nil || (item.SavedSSH && !record.SSH) || (item.SavedSudo && !record.Sudo) {
			return errSavedPassword
		}
		secret, err := d.loadKeyringPasswords(ctx, scope)
		if err != nil {
			return err
		}
		if (item.SavedSSH && secret.SSH == "") || (item.SavedSudo && secret.Sudo == "") {
			return errSavedPassword
		}
		result = discovery.Password{Destination: host.Destination, Bastion: host.Bastion, HostKey: record.HostKey}
		if item.SavedSSH {
			result.SSH = []byte(secret.SSH)
		}
		if item.SavedSudo {
			result.Sudo = []byte(secret.Sudo)
		}
		return nil
	})
	if errors.Is(err, local.ErrStoreAbsent) {
		err = errSavedPassword
	}
	return result, err
}
