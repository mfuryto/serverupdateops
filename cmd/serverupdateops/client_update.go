package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	goversion "go/version"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/clientrelease"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/webui"
	"github.com/mfuryto/serverupdateops/scripts"
)

const clientUpdateStateFile = "client-update.json"
const clientUpdateStateLimit = 8 << 20
const branchRepository = "https://github.com/mfuryto/serverupdateops.git"

var clientRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)

type savedClientUpdate struct {
	Status webui.ClientUpdateStatus
	At     time.Time
}

func newClientUpdater(state local.Store) *webui.ClientUpdate {
	return &webui.ClientUpdate{
		Check: func(ctx context.Context) (webui.ClientRelease, error) {
			release, err := checkClientRelease(ctx)
			if err == nil && release.Available {
				release.SupportsAgentBatch = supportsClientAgentBatch(ctx, "refs/tags/"+release.Latest)
			}
			return release, err
		},
		CheckBranch: func(ctx context.Context, branch string) (webui.ClientRelease, error) {
			release, err := checkClientBranch(ctx, branch)
			if err == nil && release.Available {
				release.SupportsAgentBatch = supportsClientAgentBatch(ctx, release.Latest)
			}
			return release, err
		},
		Status: func() webui.ClientUpdateStatus {
			return currentClientUpdate(state)
		},
		StartAgentBatch: func(status webui.ClientUpdateStatus) error {
			return saveClientUpdate(state, status)
		},
		SaveAgentBatch: func(previous string, batch *webui.ClientAgentBatch) error {
			return saveClientAgentBatch(state, previous, batch)
		},
		Start: func(ctx context.Context, approved string, batch *webui.ClientAgentBatch) error {
			if !clientrelease.ValidVersion(approved) {
				return errors.New("Approve a valid stable release version.")
			}
			if currentClientUpdate(state).State == "installing" {
				return errors.New("A client update is already being installed.")
			}
			release, err := checkClientRelease(ctx)
			if err != nil || release.Latest != approved || !release.Available {
				return errors.New("Check for the latest stable release and review it again.")
			}
			if batch != nil && !supportsClientAgentBatch(ctx, "refs/tags/"+approved) {
				return errors.New("This client version could not be verified to support grouped host agent updates.")
			}
			return launchClientUpdate(ctx, state, webui.ClientUpdateStatus{State: "installing", Version: approved, AgentBatch: batch}, "apply-release", approved)
		},
		StartBranch: func(ctx context.Context, branch, approved string, batch *webui.ClientAgentBatch) error {
			if !validClientBranch(branch) || !clientRevision.MatchString(approved) {
				return errors.New("Select a channel and confirm its exact commit.")
			}
			if currentClientUpdate(state).State == "installing" {
				return errors.New("A client update is already being installed.")
			}
			release, err := checkClientBranch(ctx, branch)
			if err != nil || release.Latest != approved || !release.Available {
				return errors.New("The branch changed or is already installed. Check for updates again.")
			}
			if batch != nil && !supportsClientAgentBatch(ctx, approved) {
				return errors.New("This client version could not be verified to support grouped host agent updates.")
			}
			status := webui.ClientUpdateStatus{State: "installing", Channel: branch, Version: approved, AgentBatch: batch}
			return launchClientUpdate(ctx, state, status, "apply-branch", branch, approved)
		},
	}
}

// Check the approved source before offering work that must survive the
// restart. Older clients can still be installed on their own.
func supportsClientAgentBatch(ctx context.Context, ref string) bool {
	const source = "https://raw.githubusercontent.com/mfuryto/serverupdateops/"
	const marker = "// ServerUpdateOps client agent batch protocol 1\n"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source+ref+"/internal/webui/client_agents.go", nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false
	}
	prefix := make([]byte, len(marker))
	_, err = io.ReadFull(response.Body, prefix)
	return err == nil && string(prefix) == marker
}

func launchClientUpdate(ctx context.Context, state local.Store, status webui.ClientUpdateStatus, args ...string) error {
	binary, err := installedWebBinary()
	if err != nil {
		return err
	}
	if err := saveClientUpdate(state, status); err != nil {
		return errors.New("Could not save the client update status.")
	}
	command := exec.CommandContext(ctx, "systemd-run", append([]string{"--user", "--quiet", "--collect",
		"--unit=serverupdateops-client-update", "--property=Type=exec", "--property=RuntimeMaxSec=10min", binary, "web"}, args...)...)
	if err := command.Run(); err != nil {
		// The manager might have accepted the unit before the caller lost its reply.
		return errors.New("Could not confirm that the client update started. Check its status before retrying.")
	}
	return nil
}

func validClientBranch(branch string) bool { return branch == "main" || branch == "staging" }

func checkClientBranch(ctx context.Context, branch string) (webui.ClientRelease, error) {
	if !validClientBranch(branch) {
		return webui.ClientRelease{}, errors.New("invalid client branch")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ref := "refs/heads/" + branch
	cmd := exec.CommandContext(ctx, "git", "-c", "http.followRedirects=false", "-c", "http.sslVerify=true", "ls-remote", "--exit-code", "--refs", branchRepository, ref)
	cmd.Dir = "/"
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool {
		key, _, _ := strings.Cut(entry, "=")
		return key == "GIT_SSL_NO_VERIFY" || key == "GIT_CONFIG_COUNT" || key == "GIT_CONFIG_PARAMETERS"
	})
	cmd.Env = append(env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	body, err := cmd.Output()
	if err != nil {
		return webui.ClientRelease{}, err
	}
	commit, name, _ := strings.Cut(strings.TrimSuffix(string(body), "\n"), "\t")
	if !clientRevision.MatchString(commit) || name != ref {
		return webui.ClientRelease{}, errors.New("unexpected branch reference")
	}
	channel, revision := webui.InstalledBranch()
	return webui.ClientRelease{Channel: branch, Installed: revision, Latest: commit,
		Available: channel != branch || revision != commit}, nil
}

func applyClientBranch(ctx context.Context, branch, revision string, store local.Store) error {
	status := currentClientUpdate(store)
	if !validClientBranch(branch) || !clientRevision.MatchString(revision) ||
		status.State != "installing" || status.Channel != branch || status.Version != revision {
		return errors.New("no approved branch update is pending")
	}
	command := exec.CommandContext(ctx, "/bin/sh", "-s", "--", branch, revision)
	command.Stdin = strings.NewReader(scripts.BranchUpdater)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	err := command.Run()
	status.State, status.Detail = "installed", "Client updated and dashboard restart verified."
	if err != nil {
		status.State, status.Detail = "failed", "The client update failed. Check the installed build and the client update service log."
	}
	return errors.Join(err, saveClientUpdate(store, status))
}

func checkClientRelease(ctx context.Context) (webui.ClientRelease, error) {
	current := webui.InstalledRelease()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	latest, err := clientrelease.Latest(ctx)
	if err != nil {
		return webui.ClientRelease{}, err
	}
	available := current == "" || goversion.Compare("go"+strings.TrimPrefix(latest, "v"), "go"+strings.TrimPrefix(current, "v")) > 0
	return webui.ClientRelease{Installed: current, Latest: latest, Available: available}, nil
}

func currentClientUpdate(store local.Store) webui.ClientUpdateStatus {
	var record savedClientUpdate
	err := store.WithLock(false, func(tx local.Tx) error {
		data, err := tx.ReadLimit(clientUpdateStateFile, clientUpdateStateLimit)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, &record)
	})
	if err != nil {
		return webui.ClientUpdateStatus{}
	}
	if record.Status.State == "installing" && time.Since(record.At) > 11*time.Minute {
		record.Status.State = "failed"
		record.Status.Detail = "The update worker did not report back. Check the installed build before retrying."
	}
	return record.Status
}

func saveClientUpdate(store local.Store, status webui.ClientUpdateStatus) error {
	return store.WithLock(true, func(tx local.Tx) error {
		return writeClientUpdate(tx, savedClientUpdate{Status: status, At: time.Now().UTC()})
	})
}

func saveClientAgentBatch(store local.Store, previous string, batch *webui.ClientAgentBatch) error {
	return store.WithLock(false, func(tx local.Tx) error {
		var record savedClientUpdate
		data, err := tx.ReadLimit(clientUpdateStateFile, clientUpdateStateLimit)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &record); err != nil {
			return err
		}
		current := record.Status.AgentBatch
		if record.Status.State != "installed" || current == nil || current.ID != batch.ID || current.State != previous {
			return errors.New("the approved host agent update changed")
		}
		record.Status.AgentBatch = batch
		return writeClientUpdate(tx, record)
	})
}

func writeClientUpdate(tx local.Tx, record savedClientUpdate) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(raw) > clientUpdateStateLimit {
		return errors.New("the client update record exceeds its size limit")
	}
	return tx.ReplaceLimit(clientUpdateStateFile, raw, clientUpdateStateLimit)
}

func installedWebBinary() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, ".local", "bin", "serverupdateops")
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() {
		return "", errors.New("Install the client in ~/.local/bin/serverupdateops before updating from the dashboard.")
	}
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	active, err := os.Stat(executable)
	if err != nil || !os.SameFile(file, active) {
		return "", errors.New("The running dashboard must use the installed client executable.")
	}
	return path, nil
}

func applyClientRelease(ctx context.Context, version string, store local.Store) error {
	status := currentClientUpdate(store)
	if !clientrelease.ValidVersion(version) || status.State != "installing" || status.Version != version || status.Channel != "" {
		return errors.New("no approved client release is pending")
	}
	err := installClientRelease(ctx, version)
	status.State, status.Detail = "installed", "Signed release installed and the dashboard restarted."
	if err != nil {
		status.State, status.Detail = "failed", err.Error()
	}
	return errors.Join(err, saveClientUpdate(store, status))
}

func installClientRelease(ctx context.Context, version string) error {
	binary, err := installedWebBinary()
	if err != nil {
		return err
	}
	bin := filepath.Dir(binary)
	ctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	lock, err := os.OpenFile(filepath.Join(bin, ".serverupdateops-update.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errors.New("could not open the client updater lock")
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errors.New("another client update is already running")
	}
	info, err := checkClientRelease(ctx)
	if err != nil || info.Latest != version || !info.Available {
		return errors.New("the latest stable release changed before installation")
	}
	stage, err := os.MkdirTemp(bin, ".serverupdateops-release.")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stage)
		}
	}()
	files, err := clientrelease.Stage(ctx, version, stage)
	if err != nil {
		return err
	}
	cleanup, err = installStagedClient(ctx, binary, stage, files, restartVerifiedClient)
	return err
}

func installStagedClient(ctx context.Context, binary, stage string, files []string, restart func(context.Context, string) error) (bool, error) {
	bin := filepath.Dir(binary)
	agents := filepath.Join(bin, "serverupdateops-agents")
	if err := os.Mkdir(agents, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return true, err
	}
	if entry, err := os.Lstat(agents); err != nil || !entry.IsDir() {
		return true, errors.New("the installed client agent directory is unsafe to replace")
	}
	// Preserve the installed binary and agents before replacing any of them.
	backup := filepath.Join(stage, "previous")
	if err := os.MkdirAll(filepath.Join(backup, "serverupdateops-agents"), 0700); err != nil {
		return true, err
	}
	for _, name := range files {
		path := filepath.Join(bin, name)
		entry, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !entry.Mode().IsRegular() {
			return true, errors.New("an installed client or agent path is unsafe to replace")
		}
		if err := os.Link(path, filepath.Join(backup, name)); err != nil {
			return true, err
		}
	}
	// Replace the controller after all its companions are in place.
	files = append(files[1:], files[0])
	var replaced []string
	var err error
	for _, name := range files {
		err = os.Rename(filepath.Join(stage, name), filepath.Join(bin, name))
		if err != nil {
			break
		}
		replaced = append(replaced, name)
	}
	if err == nil {
		err = restart(ctx, binary)
	}
	if err == nil {
		return true, nil
	}

	// Use a separate deadline even if installation was interrupted.
	restoreCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer stop()
	var restoreErr error
	for i := len(replaced) - 1; i >= 0; i-- {
		name := replaced[i]
		saved, target := filepath.Join(backup, name), filepath.Join(bin, name)
		if _, statErr := os.Lstat(saved); statErr == nil {
			restoreErr = errors.Join(restoreErr, os.Rename(saved, target))
		} else if errors.Is(statErr, os.ErrNotExist) {
			restoreErr = errors.Join(restoreErr, os.Remove(target))
		} else {
			restoreErr = errors.Join(restoreErr, statErr)
		}
	}
	if restoreErr == nil && restart(restoreCtx, binary) == nil {
		return true, errors.New("The new dashboard could not start. The previous client was restored.")
	}
	return false, fmt.Errorf("The client could not be restored automatically. Recovery files are in %s.", backup)
}

func restartVerifiedClient(ctx context.Context, binary string) error {
	restartCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	command := exec.CommandContext(restartCtx, "systemctl", "--user", "restart", webServiceName)
	if err := command.Run(); err != nil {
		return err
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		process, err := exec.CommandContext(restartCtx, "systemctl", "--user", "show", "-p", "MainPID", "--value", webServiceName).Output()
		if pid, parseErr := strconv.Atoi(strings.TrimSpace(string(process))); err == nil && parseErr == nil && pid > 0 {
			installed, first := os.Stat(binary)
			running, second := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
			if first == nil && second == nil && os.SameFile(installed, running) && clientDashboardReady(restartCtx) {
				return nil
			}
		}
		select {
		case <-restartCtx.Done():
			return restartCtx.Err()
		case <-ticker.C:
		}
	}
}

func clientDashboardReady(ctx context.Context) bool {
	store, err := webServiceStore()
	if err != nil {
		return false
	}
	code, err := readWebServiceCode(store, webAccessFile)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("http://127.0.0.1:%d/api/inventory", webui.DefaultPort), nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+code)
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == http.StatusOK
}
