// Package local implements private, atomic local file transactions on Linux.
package local

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	MaxSize               = 64 << 10
	MaxSnapshotSize       = 2 << 20
	MaxVendorSnapshotSize = 24 << 20
)

var (
	ErrUnsafe      = errors.New("unsafe local file or directory")
	ErrStoreAbsent = fmt.Errorf("local store directory is absent: %w", os.ErrNotExist)
)

// Store addresses an application-owned directory. All cooperating processes use
// its stable lock file for the entire read or write transaction.
type Store string

type Tx struct {
	dir *os.File
}

var ErrLocked = errors.New("local store lock is busy")

func (s Store) WithLock(create bool, run func(Tx) error) error {
	return s.withLock(create, syscall.LOCK_EX, run)
}

func (s Store) TryLock(create bool, run func(Tx) error) error {
	return s.withLock(create, syscall.LOCK_EX|syscall.LOCK_NB, run)
}

func (s Store) withLock(create bool, operation int, run func(Tx) error) error {
	dir, err := openDirectory(string(s), create)
	if !create && errors.Is(err, os.ErrNotExist) {
		return ErrStoreAbsent
	}
	if err != nil {
		return err
	}
	defer dir.Close()
	flags := syscall.O_RDONLY
	if create {
		flags = syscall.O_RDWR | syscall.O_CREAT
	}
	lock, err := openPrivate(dir, ".lock", flags)
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), operation)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return ErrLocked
	}
	if err != nil {
		return err
	}
	return run(Tx{dir: dir})
}

func openDirectory(path string, create bool) (*os.File, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || path == "/" {
		return nil, ErrUnsafe
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	const flags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		next, err := syscall.Openat(fd, part, flags, 0)
		if create && errors.Is(err, syscall.ENOENT) {
			err = syscall.Mkdirat(fd, part, 0700)
			if err == nil || errors.Is(err, syscall.EEXIST) {
				// Sync even if another process created the component.
				err = syscall.Fsync(fd)
			}
			if err == nil {
				next, err = syscall.Openat(fd, part, flags, 0)
			}
		}
		syscall.Close(fd)
		if err != nil {
			return nil, err
		}
		fd = next
	}
	dir := os.NewFile(uintptr(fd), "local directory")
	if err := verify(dir, syscall.S_IFDIR, 0700); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func verify(file *os.File, kind, mode uint32) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(file.Fd()), &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&syscall.S_IFMT != kind ||
		st.Mode&07777 != mode || (kind == syscall.S_IFREG && st.Nlink != 1) {
		return ErrUnsafe
	}
	return nil
}

func validName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name
}

func openPrivate(dir *os.File, name string, flags int) (*os.File, error) {
	if !validName(name) {
		return nil, ErrUnsafe
	}
	fd, err := syscall.Openat(int(dir.Fd()), name,
		flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	if err := verify(file, syscall.S_IFREG, 0600); err != nil {
		file.Close()
		if flags&syscall.O_EXCL != 0 {
			syscall.Unlinkat(int(dir.Fd()), name)
		}
		return nil, err
	}
	return file, nil
}

func (tx Tx) Read(name string) ([]byte, error) {
	return tx.ReadLimit(name, MaxSize)
}

func (tx Tx) ReadLimit(name string, limit int) ([]byte, error) {
	if limit < 1 || limit > MaxVendorSnapshotSize {
		return nil, ErrUnsafe
	}
	file, err := openPrivate(tx.dir, name, syscall.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if len(data) > limit {
		return nil, errors.New("local document exceeds size limit")
	}
	return data, err
}

func (tx Tx) Replace(name string, data []byte) error {
	return tx.ReplaceLimit(name, data, MaxSize)
}

func (tx Tx) ReplaceLimit(name string, data []byte, limit int) error {
	if !validName(name) || name == ".lock" || limit < 1 || limit > MaxVendorSnapshotSize || len(data) > limit {
		return ErrUnsafe
	}
	existing, err := openPrivate(tx.dir, name, syscall.O_RDONLY)
	if err == nil {
		existing.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	temp := fmt.Sprintf(".tmp-%x", nonce)
	dirFD := int(tx.dir.Fd())
	file, err := openPrivate(tx.dir, temp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL)
	if err != nil {
		return err
	}
	defer syscall.Unlinkat(dirFD, temp)
	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	if err := syscall.Renameat(dirFD, temp, dirFD, name); err != nil {
		return err
	}
	if err := tx.dir.Sync(); err != nil {
		return fmt.Errorf("replacement visible but durability unconfirmed: %w", err)
	}
	return nil
}
