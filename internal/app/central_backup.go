package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/target"
)

const centralRecoveryActor = "central-recovery"
const maxCentralBackup = local.MaxSnapshotSize + 4096

var ErrCentralBackupLocation = errors.New("central backup requires an absolute directory and a valid name")
var ErrCentralBackupExists = errors.New("central backup already exists")
var ErrCentralRestoreExists = errors.New("central restore requires a pristine destination")
var ErrCentralControllerActive = errors.New("central controller is active")

type centralBackup struct {
	SchemaVersion int             `json:"schema_version"`
	CapturedAt    time.Time       `json:"captured_at"`
	JournalSHA256 string          `json:"journal_sha256"`
	Journal       json.RawMessage `json:"journal"`
}

type CentralBackupSummary struct {
	SchemaVersion int       `json:"schema_version"`
	Name          string    `json:"name"`
	CapturedAt    time.Time `json:"captured_at"`
	JournalSHA256 string    `json:"journal_sha256"`
	Requests      int       `json:"requests"`
	Interrupted   int       `json:"interrupted"`
}

func (a App) centralStore() local.Store {
	return local.Store(filepath.Join(string(a.StateDir), "central"))
}

// WithCentralController serializes lab serving and offline restore in the
// same local state directory. Online backups use the shorter journal lock.
func (a App) WithCentralController(run func() error) error {
	lock := local.Store(filepath.Join(string(a.StateDir), "central-controller"))
	err := lock.TryLock(true, func(local.Tx) error { return run() })
	if errors.Is(err, local.ErrLocked) {
		return ErrCentralControllerActive
	}
	return err
}

func centralBackupFile(name string) string { return "central-backup-" + name + ".json" }

func (a App) BackupCentral(ctx context.Context, directory, name string) (CentralBackupSummary, error) {
	if !target.ValidLabel(name) || !filepath.IsAbs(directory) {
		return CentralBackupSummary{}, ErrCentralBackupLocation
	}
	var artifact centralBackup
	var summary CentralBackupSummary
	err := a.centralStore().WithLock(false, func(tx local.Tx) error {
		raw, err := tx.ReadLimit(centralJobFile, local.MaxSnapshotSize)
		if err != nil {
			return err
		}
		journal, err := decodeCentralJournal(raw)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		now := time.Now().UTC()
		artifact = centralBackup{1, now, digest, raw}
		summary = CentralBackupSummary{1, name, now, digest, len(journal.Records), 0}
		return nil
	})
	if err != nil {
		return CentralBackupSummary{}, err
	}
	err = local.Store(directory).WithLock(true, func(tx local.Tx) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := tx.ReadLimit(centralBackupFile(name), maxCentralBackup); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return err
			}
			return ErrCentralBackupExists
		}
		data, err := json.Marshal(artifact)
		if err != nil {
			return err
		}
		return tx.ReplaceLimit(centralBackupFile(name), data, maxCentralBackup)
	})
	return summary, err
}

func (a App) RestoreCentral(ctx context.Context, directory, name string) (CentralBackupSummary, error) {
	if !target.ValidLabel(name) || !filepath.IsAbs(directory) {
		return CentralBackupSummary{}, ErrCentralBackupLocation
	}
	var artifact centralBackup
	var journal centralJournal
	err := local.Store(directory).WithLock(false, func(tx local.Tx) error {
		data, err := tx.ReadLimit(centralBackupFile(name), maxCentralBackup)
		if err != nil {
			return err
		}
		if json.Unmarshal(data, &artifact) != nil || artifact.SchemaVersion != 1 || artifact.CapturedAt.IsZero() {
			return ErrCorrupt
		}
		canonical, err := json.Marshal(artifact)
		if err != nil || !bytes.Equal(canonical, data) {
			return ErrCorrupt
		}
		sum := sha256.Sum256(artifact.Journal)
		if hex.EncodeToString(sum[:]) != artifact.JournalSHA256 {
			return ErrCorrupt
		}
		journal, err = decodeCentralJournal(artifact.Journal)
		return err
	})
	if err != nil {
		return CentralBackupSummary{}, err
	}
	summary := CentralBackupSummary{1, name, artifact.CapturedAt, artifact.JournalSHA256, len(journal.Records), 0}
	err = a.WithCentralController(func() error {
		return a.centralStore().WithLock(true, func(tx local.Tx) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := tx.ReadLimit(centralJobFile, local.MaxSnapshotSize); !errors.Is(err, os.ErrNotExist) {
				if err != nil {
					return err
				}
				return ErrCentralRestoreExists
			}
			now := time.Now().UTC()
			for i := range journal.Records {
				entry := &journal.Records[i]
				if entry.Job.State == "running" {
					generation := entry.Lease.Generation
					entry.Job.State, entry.Lease = "interrupted", nil
					entry.Job.FinishedAt = centralFinishedAt(entry.Job, now)
					if err := journal.recordEvent(centralRecoveryActor, entry.Job, "restore_interrupted", generation, now); err != nil {
						return err
					}
					summary.Interrupted++
				}
				if entry.Lease != nil {
					entry.Lease.Token = ""
				}
			}
			return saveCentralJournal(tx, journal)
		})
	})
	return summary, err
}
