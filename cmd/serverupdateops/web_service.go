package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/webui"
)

const webServiceName = "serverupdateops-web.service"
const webAccessFile = "access-code"
const webMaintenanceFile = "maintenance-code"

const webServiceUnit = `[Unit]
Description=ServerUpdateOps local browser dashboard
StartLimitIntervalSec=60s
StartLimitBurst=3

[Service]
Type=exec
ExecStart="%h/.local/bin/serverupdateops" web --service
RuntimeDirectory=serverupdateops-web
RuntimeDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=default.target
`

func webServiceStore() (local.Store, error) {
	runtime := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(runtime) || filepath.Clean(runtime) == "/" {
		return "", errors.New("the user service requires an absolute XDG_RUNTIME_DIR")
	}
	return local.Store(filepath.Join(runtime, "serverupdateops-web")), nil
}

func saveWebServiceCodes(access, maintenance string) error {
	store, err := webServiceStore()
	if err != nil {
		return err
	}
	if err := store.WithLock(true, func(tx local.Tx) error {
		if err := tx.Replace(webMaintenanceFile, []byte(maintenance)); err != nil {
			return err
		}
		return tx.Replace(webAccessFile, []byte(access))
	}); err != nil {
		return fmt.Errorf("store the private access code: %w", err)
	}
	return nil
}

func readWebServiceCode(store local.Store, file string) (string, error) {
	var code []byte
	err := store.WithLock(false, func(tx local.Tx) error {
		var err error
		code, err = tx.ReadLimit(file, 64)
		return err
	})
	if err != nil {
		return "", err
	}
	if len(code) != 64 {
		return "", errors.New("invalid service access code")
	}
	if _, err := hex.DecodeString(string(code)); err != nil {
		return "", errors.New("invalid service access code")
	}
	return string(code), nil
}

func printWebServiceCode(output io.Writer, file string) error {
	store, err := webServiceStore()
	if err != nil {
		return err
	}
	code, err := readWebServiceCode(store, file)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, local.ErrStoreAbsent) {
		return errors.New("access code unavailable; check systemctl --user status " + webServiceName)
	}
	if err != nil {
		return fmt.Errorf("read the private access code: %w", err)
	}
	_, err = fmt.Fprintln(output, code)
	return err
}

func installWebService(ctx context.Context, output, diagnostics io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	running, err := os.Stat(executable)
	if err != nil {
		return err
	}
	installed, err := os.Stat(filepath.Join(home, ".local", "bin", "serverupdateops"))
	if err != nil || !os.SameFile(running, installed) {
		return errors.New("run this command using the binary installed in ~/.local/bin/serverupdateops")
	}
	store, err := webServiceStore()
	if err != nil {
		return err
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	systemctl := func(stdout io.Writer, args ...string) error {
		command := exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...)
		command.Stdout, command.Stderr = stdout, diagnostics
		return command.Run()
	}
	if err := systemctl(io.Discard, "show-environment"); err != nil {
		return fmt.Errorf("contact the systemd user manager: %w", err)
	}
	if err := writeWebServiceUnit(filepath.Join(config, "systemd", "user")); err != nil {
		return err
	}
	if err := systemctl(io.Discard, "daemon-reload"); err != nil {
		return fmt.Errorf("reload systemd user units: %w", err)
	}
	if err := systemctl(output, "enable", "--now", webServiceName); err != nil {
		return fmt.Errorf("start the dashboard user service: %w", err)
	}

	ready, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := readWebServiceCode(store, webAccessFile)
		switch {
		case err == nil:
			_, err := fmt.Fprintf(output, "Open http://127.0.0.1:%d/ and use `serverupdateops web code` to read the access code.\n", webui.DefaultPort)
			return err
		case !errors.Is(err, os.ErrNotExist) && !errors.Is(err, local.ErrStoreAbsent):
			return fmt.Errorf("read the service access code: %w", err)
		}
		select {
		case <-ready.Done():
			return errors.New("the dashboard did not become ready; check systemctl --user status " + webServiceName)
		case <-ticker.C:
		}
	}
}

func writeWebServiceUnit(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".serverupdateops-web-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := io.WriteString(file, webServiceUnit)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	path := filepath.Join(dir, webServiceName)
	if err := os.Link(file.Name(), path); !errors.Is(err, os.ErrExist) {
		return err
	}
	existing, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if existing.Mode().IsRegular() && existing.Size() == int64(len(webServiceUnit)) {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(data) == webServiceUnit {
			return nil
		}
	}
	return fmt.Errorf("a different user unit already exists at %s", path)
}
