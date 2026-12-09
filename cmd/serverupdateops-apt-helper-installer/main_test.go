package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/local"
)

func TestInstallRequiresTrustedSignatureAndMonotonicSequence(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "helper")
	store := local.Store(filepath.Join(dir, "state"))
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(text string, sequence uint64) helperbundle.Bundle {
		t.Helper()
		bundle, err := helperbundle.Sign(private, []byte(text), runtime.GOARCH, sequence)
		if err != nil {
			t.Fatal(err)
		}
		return bundle
	}
	initial := sign("initial helper", 1)
	update := sign("updated helper", 2)
	for _, bundle := range []helperbundle.Bundle{initial, update, update} {
		result, err := applyBundle(store, destination, bundle, public)
		if err != nil || result.Digest != bundle.Digest {
			t.Fatalf("installation failed: %+v, %v", result, err)
		}
	}
	if _, err := applyBundle(store, destination, initial, public); !errors.Is(err, errSequence) {
		t.Fatalf("accepted older sequence: %v", err)
	}
	if _, err := applyBundle(store, destination, sign("different artifact", 2), public); !errors.Is(err, errSequence) {
		t.Fatalf("accepted conflicting sequence: %v", err)
	}
	if _, err := applyBundle(store, destination, update, other); !errors.Is(err, helperbundle.ErrBundle) {
		t.Fatalf("accepted unknown signer: %v", err)
	}
	tampered := sign("new helper", 3)
	tampered.Binary[0] ^= 1
	if _, err := applyBundle(store, destination, tampered, public); !errors.Is(err, helperbundle.ErrBundle) {
		t.Fatalf("accepted modified executable: %v", err)
	}
	if err := store.WithLock(false, func(tx local.Tx) error {
		return tx.Replace("transactions.json", []byte(`[{"result":{"status":"dispatching"}}]`))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := applyBundle(store, destination, sign("next", 3), public); err == nil {
		t.Fatal("replaced helper during an unresolved transaction")
	}
	got, err := os.ReadFile(destination)
	if err != nil || string(got) != "updated helper" {
		t.Fatalf("unexpected installed artifact: %q, %v", got, err)
	}
	info, err := os.Stat(destination)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatalf("unexpected executable or permissions: %v, %v", info, err)
	}
}
