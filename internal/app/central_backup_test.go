package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/local"
)

func TestCentralRestoreRejectsAlteredBackup(t *testing.T) {
	source := App{StateDir: local.Store(filepath.Join(t.TempDir(), "source"))}
	if err := source.centralStore().WithLock(true, func(tx local.Tx) error {
		return saveCentralJournal(tx, centralJournal{SchemaVersion: 1, Records: []centralRecord{}})
	}); err != nil {
		t.Fatal(err)
	}
	dest := App{StateDir: local.Store(filepath.Join(t.TempDir(), "destination"))}
	dir := filepath.Join(t.TempDir(), "backups")
	if _, err := source.BackupCentral(t.Context(), dir, "fixture"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, centralBackupFile("fixture"))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	modified := strings.Replace(string(raw), `"records":[]`, `"records":null`, 1)
	if err := os.WriteFile(path, []byte(modified), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := dest.RestoreCentral(t.Context(), dir, "fixture"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt backup accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(string(dest.centralStore()), centralJobFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid recovery wrote destination state: %v", err)
	}
}
