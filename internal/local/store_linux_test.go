package local

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
)

func TestAtomicReplacement(t *testing.T) {
	store := Store(filepath.Join(t.TempDir(), "store"))
	path := filepath.Join(string(store), "record")
	old := bytes.Repeat([]byte("a"), MaxSize)
	next := bytes.Repeat([]byte("b"), MaxSize)
	if err := store.WithLock(true, func(tx Tx) error { return tx.Replace("record", old) }); err != nil {
		t.Fatal(err)
	}
	original, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	done := make(chan error, 1)
	go func() {
		for range 100 {
			data, err := os.ReadFile(path)
			if err != nil {
				done <- err
				return
			}
			if !bytes.Equal(data, old) && !bytes.Equal(data, next) {
				done <- errors.New("reader saw a partial replacement")
				return
			}
		}
		done <- nil
	}()
	if err := store.WithLock(false, func(tx Tx) error {
		if err := tx.Replace("record", next); err != nil {
			return err
		}
		return tx.Replace("record", make([]byte, MaxSize+1))
	}); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("oversize write: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len(old))
	if _, err := original.ReadAt(data, 0); err != nil || !bytes.Equal(data, old) {
		t.Fatal("replacement modified the open original")
	}
	if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, next) {
		t.Fatal("failed write changed the current record")
	}
	entries, err := os.ReadDir(string(store))
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected directory contents: %v (%v)", entries, err)
	}
}

func TestConcurrentTransactions(t *testing.T) {
	store := Store(filepath.Join(t.TempDir(), "store"))
	if err := store.WithLock(true, func(tx Tx) error { return tx.Replace("counter", []byte("0")) }); err != nil {
		t.Fatal(err)
	}
	const count = 32
	var group sync.WaitGroup
	for range count {
		group.Go(func() {
			if err := store.WithLock(false, func(tx Tx) error {
				data, err := tx.Read("counter")
				if err != nil {
					return err
				}
				value, err := strconv.Atoi(string(data))
				if err != nil {
					return err
				}
				return tx.Replace("counter", []byte(strconv.Itoa(value+1)))
			}); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	data, err := os.ReadFile(filepath.Join(string(store), "counter"))
	if err != nil || string(data) != strconv.Itoa(count) {
		t.Fatalf("lost update: %q (%v)", data, err)
	}
}

func TestUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "hard link", "fifo", "directory", "public file"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			store := Store(filepath.Join(root, "store"))
			outside := filepath.Join(root, "outside")
			if err := os.WriteFile(outside, []byte("canary"), 0600); err != nil {
				t.Fatal(err)
			}
			var path string
			err := store.WithLock(true, func(tx Tx) error {
				path = filepath.Join(string(store), "record")
				switch kind {
				case "symlink":
					return os.Symlink(outside, path)
				case "hard link":
					return os.Link(outside, path)
				case "fifo":
					return syscall.Mkfifo(path, 0600)
				case "directory":
					return os.Mkdir(path, 0700)
				default:
					return os.WriteFile(path, nil, 0644)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.WithLock(false, func(tx Tx) error {
				if _, err := tx.Read("record"); err == nil {
					t.Fatal("accepted unsafe read")
				}
				return tx.Replace("record", []byte("changed"))
			}); err == nil {
				t.Fatal("accepted unsafe replacement")
			}
			if data, err := os.ReadFile(outside); err != nil || string(data) != "canary" {
				t.Fatal("outside file was modified")
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUnsafeDirectoryAndLock(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "store")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	fail := func(Tx) error {
		t.Fatal("unsafe store reached transaction")
		return nil
	}
	if err := Store(dir).WithLock(true, fail); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("public directory: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := Store(filepath.Join(link, "nested")).WithLock(true, fail); err == nil {
		t.Fatal("followed directory symlink")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "absent"), filepath.Join(dir, ".lock")); err != nil {
		t.Fatal(err)
	}
	if err := Store(dir).WithLock(true, fail); err == nil {
		t.Fatal("followed lock symlink")
	}
}

func TestCrossProcessLock(t *testing.T) {
	if path := os.Getenv("SERVERUPDATEOPS_TEST_LOCK"); path != "" {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if os.Getenv("SERVERUPDATEOPS_TEST_LOCK_BUSY") == "true" {
			if !errors.Is(err, syscall.EWOULDBLOCK) {
				t.Fatalf("expected lock contention, got %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		return
	}
	store := Store(filepath.Join(t.TempDir(), "store"))
	check := func(busy bool) error {
		child := exec.Command(os.Args[0], "-test.run=^TestCrossProcessLock$")
		child.Env = append(os.Environ(),
			"SERVERUPDATEOPS_TEST_LOCK="+filepath.Join(string(store), ".lock"),
			"SERVERUPDATEOPS_TEST_LOCK_BUSY="+strconv.FormatBool(busy))
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("child lock probe failed: %v\n%s", err, output)
		}
		return nil
	}
	if err := store.WithLock(true, func(Tx) error { return check(true) }); err != nil {
		t.Fatal(err)
	}
	check(false)
}
