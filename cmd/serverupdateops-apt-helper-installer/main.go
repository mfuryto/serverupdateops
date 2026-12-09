// serverupdateops-apt-helper-installer installs a root-authorized helper bundle.
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"github.com/mfuryto/serverupdateops/internal/helperbundle"
	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const (
	trustPath  = "/etc/serverupdateops/apt-helper-signing.pem"
	ledgerName = "apt-helper-installation.json"
)

var errSequence = errors.New("helper bundle sequence is older than or conflicts with the accepted sequence")

func main() {
	if len(os.Args) == 6 && os.Args[1] == "bundle" && os.Geteuid() != 0 {
		if err := makeBundle(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 1 || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Use the no-arguments installation command as root, or bundle PRIVATE_KEY BINARY ARCH SEQUENCE as a signing user.")
		os.Exit(1)
	}
	if err := install(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "APT helper installation refused:", err)
		os.Exit(1)
	}
}

func makeBundle(args []string, output io.Writer) error {
	key, err := readBounded(args[0], 4096)
	if err != nil {
		return err
	}
	defer clear(key)
	private, err := helperbundle.PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(private)
	binary, err := readBounded(args[1], helperbundle.MaxBinary)
	if err != nil {
		return err
	}
	sequence, err := strconv.ParseUint(args[3], 10, 64)
	if err != nil {
		return err
	}
	bundle, err := helperbundle.Sign(private, binary, args[2], sequence)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(bundle)
}

func install(input io.Reader, output io.Writer) error {
	if !protectedPath(trustPath, false) || !protectedPath(filepath.Dir(rolloutwire.HelperPath), true) {
		return errors.New("root-owned signing key or installation directory is unavailable")
	}
	key, err := readBounded(trustPath, 4096)
	if err != nil {
		return err
	}
	public, err := helperbundle.PublicKey(key)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(os.Stderr, rolloutwire.HelperReady); err != nil {
		return err
	}
	bundle, err := helperbundle.Decode(input)
	if err != nil {
		return err
	}
	result, err := applyBundle(local.Store(rolloutwire.HelperTransactionsDir), rolloutwire.HelperPath, bundle, public)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

func applyBundle(store local.Store, destination string, bundle helperbundle.Bundle, public ed25519.PublicKey) (helperbundle.Result, error) {
	if bundle.Architecture != runtime.GOARCH || !bundle.Verify(public) {
		return helperbundle.Result{}, helperbundle.ErrBundle
	}
	result := helperbundle.Result{Sequence: bundle.Sequence, Digest: bundle.Digest}
	err := store.TryLock(true, func(tx local.Tx) error {
		data, err := tx.Read(rolloutwire.HelperTransactionsFile)
		if err == nil {
			var receipts []struct {
				Result rolloutwire.Result `json:"result"`
			}
			if json.Unmarshal(data, &receipts) != nil || receipts == nil {
				return errors.New("invalid APT transaction journal")
			}
			for _, receipt := range receipts {
				if receipt.Result.Status != "verified" {
					return errors.New("resolve the recorded APT transaction first")
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}

		data, err = tx.Read(ledgerName)
		if err == nil {
			var previous helperbundle.Result
			if json.Unmarshal(data, &previous) != nil || previous.Sequence == 0 || !rolloutwire.ValidDigest(previous.Digest) {
				return errors.New("invalid helper installation journal")
			}
			if previous.Sequence > result.Sequence || (previous.Sequence == result.Sequence && previous.Digest != result.Digest) {
				return errSequence
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		// Reserve the sequence first. The same bundle can finish an interrupted installation.
		record, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := tx.Replace(ledgerName, record); err != nil {
			return err
		}
		return replaceExecutable(destination, bundle.Binary)
	})
	return result, err
}

func replaceExecutable(destination string, binary []byte) error {
	parent := filepath.Dir(destination)
	file, err := os.CreateTemp(parent, ".serverupdateops-apt-helper-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(binary)
	if err = errors.Join(err, file.Chmod(0755), file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), destination); err != nil {
		return err
	}
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func protectedPath(path string, directory bool) bool {
	for path != "/" {
		info, err := os.Lstat(path)
		if err != nil || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return false
		}
		if directory {
			if !info.IsDir() {
				return false
			}
		} else if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return false
		}
		directory = true
		path = filepath.Dir(path)
	}
	return true
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("input exceeds the supported size or could not be read")
	}
	return data, nil
}
