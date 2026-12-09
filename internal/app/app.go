package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
)

type App struct {
	ConfigDir local.Store
	StateDir  local.Store
}

const (
	configFile   = "config.json"
	configBackup = "config.backup.json"
	stateFile    = "state.json"
	stateBackup  = "state.backup.json"
)

func FromEnvironment() (App, error) {
	config, err := xdgDirectory("XDG_CONFIG_HOME", ".config")
	if err != nil {
		return App{}, err
	}
	state, err := xdgDirectory("XDG_STATE_HOME", ".local/state")
	if err != nil {
		return App{}, err
	}
	return App{ConfigDir: config, StateDir: state}, nil
}

func xdgDirectory(variable, fallback string) (local.Store, error) {
	base := os.Getenv(variable)
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return "", errors.New("an absolute home directory is required")
		}
		base = filepath.Join(home, fallback)
	}
	return local.Store(filepath.Join(base, "serverupdateops")), nil
}

func (a App) InitConfig() error {
	return a.ConfigDir.WithLock(true, func(tx local.Tx) error {
		data, err := tx.Read(configFile)
		if errors.Is(err, os.ErrNotExist) {
			return write(tx, configFile, Config{SchemaVersion: SchemaVersion})
		}
		if err != nil {
			return err
		}
		_, err = currentConfig(data)
		return err
	})
}

func (a App) Config() (Config, error) {
	return readDocument(a.ConfigDir, configFile, currentConfig)
}

func currentConfig(data []byte) (Config, error) {
	config, legacy, err := decodeConfig(data)
	if legacy {
		return Config{}, ErrLegacy
	}
	return config, err
}

func (a App) MigrateConfig() error {
	return a.ConfigDir.WithLock(false, func(tx local.Tx) error {
		data, err := tx.Read(configFile)
		if err != nil {
			return err
		}
		config, legacy, err := decodeConfig(data)
		if err != nil || !legacy {
			return err
		}
		if err := tx.Replace(configBackup, data); err != nil {
			return err
		}
		return write(tx, configFile, config)
	})
}

func (a App) InitState() error {
	return a.StateDir.WithLock(true, func(tx local.Tx) error {
		data, err := tx.Read(stateFile)
		if errors.Is(err, os.ErrNotExist) {
			return write(tx, stateFile, State{SchemaVersion: SchemaVersion, CreatedAt: time.Now().UTC()})
		}
		if err != nil {
			return err
		}
		_, err = decodeState(data)
		return err
	})
}

func (a App) State() (State, error) {
	return readDocument(a.StateDir, stateFile, decodeState)
}

func (a App) BackupState() error {
	return a.StateDir.WithLock(false, func(tx local.Tx) error {
		data, err := tx.Read(stateFile)
		if err != nil {
			return err
		}
		if _, err := decodeState(data); err != nil {
			return err
		}
		return tx.Replace(stateBackup, data)
	})
}

func (a App) RestoreState() error {
	return a.StateDir.WithLock(false, func(tx local.Tx) error {
		data, err := tx.Read(stateBackup)
		if err != nil {
			return fmt.Errorf("read state backup: %w", err)
		}
		if _, err := decodeState(data); err != nil {
			return fmt.Errorf("validate state backup: %w", err)
		}
		current, err := tx.Read(stateFile)
		if err == nil {
			if _, err := decodeState(current); errors.Is(err, ErrVersion) {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return tx.Replace(stateFile, data)
	})
}

func readDocument[T any](store local.Store, name string, decode func([]byte) (T, error)) (T, error) {
	var result T
	err := store.WithLock(false, func(tx local.Tx) error {
		data, err := tx.Read(name)
		if err != nil {
			return err
		}
		result, err = decode(data)
		return err
	})
	return result, err
}

func write(tx local.Tx, name string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return tx.Replace(name, append(data, '\n'))
}
