// serverupdateops-apt-helper runs one root-authorized, bounded APT action.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/mfuryto/serverupdateops/internal/local"
	"github.com/mfuryto/serverupdateops/internal/rolloutwire"
)

const (
	baseDir     = "/var/lib/serverupdateops"
	ledgerFile  = rolloutwire.HelperTransactionsFile
	guardEnv    = "SERVERUPDATEOPS_APT_GUARD"
	maxArtifact = 512 << 20
)

type entry struct {
	Request    rolloutwire.Request `json:"request"`
	Invocation string              `json:"invocation"`
	Result     rolloutwire.Result  `json:"result"`
}

var invocationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func main() {
	if os.Geteuid() == 0 && len(os.Args) == 1 {
		if _, err := io.WriteString(os.Stderr, rolloutwire.HelperReady); err != nil {
			os.Exit(1)
		}
	}
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "ServerUpdateOps APT helper refused or could not complete the request")
		os.Exit(1)
	}
}

func run(args []string, input io.Reader, output io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("root required")
	}
	if len(args) == 1 && args[0] == "guard" {
		var request rolloutwire.Request
		if json.Unmarshal([]byte(os.Getenv(guardEnv)), &request) != nil || !request.Valid() ||
			!time.Now().Before(request.ExpiresAt) {
			return errors.New("invalid or expired guard")
		}
		if err := validateActions(input, request.Change); err != nil {
			return err
		}
		if !artifactMatches(request.Change) {
			return errors.New("artifact changed before dpkg")
		}
		return nil
	}
	var request rolloutwire.Request
	if len(args) != 0 || readJSON(input, &request) != nil || !request.Valid() {
		return errors.New("invalid request")
	}
	result := rolloutwire.Result{Version: 1, Plan: request.Plan, Status: "denied", Reason: "policy"}
	if !authorized(request.Change) || !protectedDirectory(baseDir) {
		return json.NewEncoder(output).Encode(result)
	}
	err := local.Store(rolloutwire.HelperTransactionsDir).WithLock(true, func(tx local.Tx) error {
		var entries []entry
		data, err := tx.Read(ledgerFile)
		if err == nil {
			err = json.Unmarshal(data, &entries)
		} else if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			return err
		}
		blocked := false
		for _, previous := range entries {
			if !previous.Request.Valid() || !previous.Result.Valid(previous.Request.Plan) {
				return errors.New("invalid remote journal")
			}
			if previous.Request.Plan == request.Plan {
				if previous.Request.Change != request.Change || !previous.Request.ExpiresAt.Equal(request.ExpiresAt) {
					return errors.New("request does not match remote journal")
				}
				result = previous.Result
				if result.Status == "verified" {
					result = verify(previous)
				}
				return nil
			}
			blocked = blocked || previous.Result.Status != "verified"
		}
		if request.Operation == "status" {
			result.Status, result.Reason = "unknown", "missing_receipt"
			return nil
		}
		if blocked || !time.Now().Before(request.ExpiresAt) || request.ExpiresAt.After(time.Now().Add(31*time.Minute)) {
			result.Reason = "expired_or_blocked"
			return nil
		}
		invocation := serviceInvocation(request.Change.Service)
		if invocation == "" || !installedPackage(request.Change, request.Change.Installed) ||
			!auditClean() || !nativeUpgrade(request.Change) {
			result.Reason = "baseline"
			return nil
		}
		if !artifactMatches(request.Change) {
			result.Reason = "artifact"
			return nil
		}
		result.Status, result.Reason = "unknown", "apt_incomplete"
		current := entry{Request: request, Invocation: invocation, Result: result}
		entries = append(entries, current)
		if err := save(tx, entries); err != nil {
			return err
		}
		if err := apply(request); err != nil {
			return nil
		}
		result = verify(current)
		entries[len(entries)-1].Result = result
		return save(tx, entries)
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

func save(tx local.Tx, entries []entry) error {
	data, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return tx.Replace(ledgerFile, data)
}

func readJSON(reader io.Reader, value any) error {
	const max = 16 << 10
	data, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil || len(data) > max {
		return errors.New("oversized request or policy")
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func protectedDirectory(path string) bool {
	for path != "/" {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return false
		}
		path = filepath.Dir(path)
	}
	return true
}

func protectedFile(path string) (*os.File, error) {
	if !protectedDirectory(filepath.Dir(path)) {
		return nil, errors.New("unprotected directory")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unprotected file")
	}
	return os.Open(path)
}

func authorized(change rolloutwire.Change) bool {
	file, err := protectedFile("/etc/serverupdateops/apt-rollout.json")
	if err != nil {
		return false
	}
	defer file.Close()
	var policy struct {
		Version int                  `json:"schema_version"`
		Allowed []rolloutwire.Change `json:"allowed"`
	}
	if readJSON(file, &policy) != nil || policy.Version != 1 {
		return false
	}
	for _, entry := range policy.Allowed {
		if !entry.Valid() {
			return false
		}
	}
	for _, entry := range policy.Allowed {
		if entry == change {
			return true
		}
	}
	return false
}

func artifactPath(change rolloutwire.Change) string {
	return filepath.Join(baseDir, "apt-artifacts", change.Artifact+".deb")
}

func artifactMatches(change rolloutwire.Change) bool {
	file, err := protectedFile(artifactPath(change))
	if err != nil {
		return false
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, maxArtifact+1))
	return err == nil && size <= maxArtifact && hex.EncodeToString(hash.Sum(nil)) == change.Artifact
}

func command(path string, args ...string) *exec.Cmd {
	cmd := exec.Command(path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
	return cmd
}

func nativeUpgrade(change rolloutwire.Change) bool {
	arch, err := command("/usr/bin/dpkg", "--print-architecture").Output()
	return err == nil && strings.TrimSpace(string(arch)) == change.Architecture &&
		command("/usr/bin/dpkg", "--compare-versions", change.Candidate, "gt", change.Installed).Run() == nil
}

func installedPackage(change rolloutwire.Change, version string) bool {
	selector := change.Package + ":" + change.Architecture
	out, err := command("/usr/bin/dpkg-query", "-W", "-f=${Version}\\n${db:Status-Abbrev}", "--", selector).Output()
	return err == nil && string(out) == version+"\nii "
}

func auditClean() bool {
	audit, err := command("/usr/bin/dpkg", "--audit").Output()
	return err == nil && strings.TrimSpace(string(audit)) == ""
}

func serviceInvocation(service string) string {
	query, err := command("/usr/bin/systemctl", "show", "--property=ActiveState", "--property=InvocationID", "--", service).Output()
	if err != nil {
		return ""
	}
	var active bool
	var invocation string
	for line := range strings.SplitSeq(string(query), "\n") {
		if line == "ActiveState=active" {
			active = true
		}
		if value, ok := strings.CutPrefix(line, "InvocationID="); ok {
			invocation = value
		}
	}
	if !active || !invocationPattern.MatchString(invocation) || invocation == strings.Repeat("0", 32) {
		return ""
	}
	return invocation
}

func verify(current entry) rolloutwire.Result {
	change := current.Request.Change
	invocation := serviceInvocation(change.Service)
	result := rolloutwire.Result{
		Version: 1, Plan: current.Request.Plan, Status: "failed", Reason: "verification",
		PackageInstalled: installedPackage(change, change.Candidate), DPKGAuditClean: auditClean(),
		ServiceActive: invocation != "", NewInvocation: invocation != "" && invocation != current.Invocation,
	}
	_, rebootErr := os.Stat("/run/reboot-required")
	result.RebootRequired = rebootErr == nil
	if result.PackageInstalled && result.ServiceActive && result.NewInvocation && result.DPKGAuditClean {
		switch {
		case result.RebootRequired:
			result.Status, result.Reason = "needs_reboot", ""
		case errors.Is(rebootErr, os.ErrNotExist):
			result.Status, result.Reason = "verified", ""
		}
	}
	return result
}

func apply(request rolloutwire.Request) error {
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	// APT must ingest the staged local file. Expose only local acquire
	// methods so even a changed solver cannot fetch anything remotely.
	methods, err := os.MkdirTemp(baseDir, ".apt-methods-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(methods)
	if err := os.Chmod(methods, 0755); err != nil {
		return err
	}
	for _, method := range []string{"file", "copy", "store"} {
		if err := os.Symlink(filepath.Join("/usr/lib/apt/methods", method), filepath.Join(methods, method)); err != nil {
			return err
		}
	}
	guard := rolloutwire.HelperPath + " guard"
	cmd := command("/usr/bin/apt-get", "--yes", "--no-remove", "--only-upgrade",
		"-o", "Dir::Bin::Methods="+methods, "-o", "APT::Get::AutomaticRemove=false",
		"-o", "Debug::NoLocking=false", "-o", "APT::Get::Simulate=false",
		"-o", "PackageManager::Configure=all", "-o", "DPkg::ConfigurePending=false", "-o", "DPkg::Lock::Timeout=0",
		"-o", "DPkg::Pre-Install-Pkgs::="+guard, "-o", "DPkg::Tools::options::"+rolloutwire.HelperPath+"::Version=3",
		"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=",
		"install", "--", artifactPath(request.Change))
	cmd.Env = append(cmd.Env, guardEnv+"="+string(data))
	// Keep native stdout and stderr out of the SSH response.
	return cmd.Run()
}

func validateActions(reader io.Reader, change rolloutwire.Change) error {
	limited := &io.LimitedReader{R: reader, N: 1<<20 + 1}
	scanner := bufio.NewScanner(limited)
	if !scanner.Scan() || scanner.Text() != "VERSION 3" {
		return errors.New("APT hook did not provide version 3 actions")
	}
	for scanner.Scan() && scanner.Text() != "" {
	}
	unpacked, configured := false, false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 9 || fields[0] != change.Package ||
			fields[1] != change.Installed || fields[2] != change.Architecture ||
			fields[4] != "<" || fields[5] != change.Candidate || fields[6] != change.Architecture {
			return errors.New("APT transaction drift")
		}
		switch {
		case !unpacked && !configured && fields[8] == artifactPath(change):
			unpacked = true
		case unpacked && !configured && fields[8] == "**CONFIGURE**":
			configured = true
		default:
			return errors.New("APT action outside the approved transaction")
		}
	}
	if scanner.Err() != nil || limited.N == 0 || !unpacked || !configured {
		return errors.New("incomplete APT transaction")
	}
	return nil
}
