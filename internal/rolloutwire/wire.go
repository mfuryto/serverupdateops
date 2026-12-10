// Package rolloutwire defines the narrow request shared by the controller and helper.
package rolloutwire

import (
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"time"
)

const HelperPath = "/usr/libexec/serverupdateops-apt-helper"
const PolicyPath = "/etc/serverupdateops/apt-rollout.json"
const HelperReady = "SERVERUPDATEOPS_APT_HELPER_READY_1\n"
const HelperTransactionsDir = "/var/lib/serverupdateops/apt-transactions"
const HelperTransactionsFile = "transactions.json"

var (
	digest  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	name    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	arch    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	version = regexp.MustCompile(`^[0-9][A-Za-z0-9.+:~_-]{0,255}$`)
	unit    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{0,126}\.service$`)
)

type Change struct {
	Package      string `json:"package"`
	Architecture string `json:"architecture"`
	Installed    string `json:"installed"`
	Candidate    string `json:"candidate"`
	Artifact     string `json:"artifact_sha256"`
	Service      string `json:"service"`
}

type Policy struct {
	Version int      `json:"schema_version"`
	Allowed []Change `json:"allowed"`
}

func (p Policy) Valid() bool {
	if p.Version != 1 {
		return false
	}
	for _, change := range p.Allowed {
		if !change.Valid() {
			return false
		}
	}
	return true
}

func (c Change) Valid() bool {
	return name.MatchString(c.Package) && arch.MatchString(c.Architecture) &&
		c.Architecture != "any" && c.Architecture != "all" && c.Architecture != "native" &&
		version.MatchString(c.Installed) && version.MatchString(c.Candidate) && c.Installed != c.Candidate &&
		ValidDigest(c.Artifact) && ValidService(c.Service)
}

type Request struct {
	Version   int       `json:"schema_version"`
	Operation string    `json:"operation"`
	Plan      string    `json:"plan_digest"`
	ExpiresAt time.Time `json:"expires_at"`
	Change    Change    `json:"change"`
}

func (r Request) Valid() bool {
	return r.Version == 1 && (r.Operation == "apply" || r.Operation == "status") &&
		ValidDigest(r.Plan) && !r.ExpiresAt.IsZero() && r.Change.Valid()
}

type Result struct {
	Version          int    `json:"schema_version"`
	Plan             string `json:"plan_digest"`
	Status           string `json:"status"`
	PackageInstalled bool   `json:"package_version_verified"`
	ServiceActive    bool   `json:"service_active"`
	NewInvocation    bool   `json:"new_service_invocation"`
	DPKGAuditClean   bool   `json:"dpkg_audit_clean"`
	RebootRequired   bool   `json:"reboot_required"`
	Reason           string `json:"reason,omitempty"`
}

func (r Result) Valid(plan string) bool {
	if r.Version != 1 || r.Plan != plan {
		return false
	}
	switch r.Reason {
	case "", "policy", "expired_or_blocked", "baseline", "artifact", "apt_incomplete", "verification", "missing_receipt":
	default:
		return false
	}
	switch r.Status {
	case "verified":
		return r.PackageInstalled && r.ServiceActive && r.NewInvocation && r.DPKGAuditClean && !r.RebootRequired
	case "needs_reboot":
		return r.RebootRequired
	case "unknown", "failed", "denied":
		return true
	default:
		return false
	}
}

func ValidDigest(value string) bool  { return digest.MatchString(value) }
func ValidService(value string) bool { return unit.MatchString(value) }

// ValidateHostKey accepts exactly one raw Ed25519 public key, without options
// or comments. The wire blob contains two length-prefixed SSH strings.
func ValidateHostKey(key string) error {
	encoded, ok := strings.CutPrefix(key, "ssh-ed25519 ")
	data, err := base64.StdEncoding.DecodeString(encoded)
	if !ok || err != nil || len(data) != 51 || base64.StdEncoding.EncodeToString(data) != encoded ||
		string(data[:19]) != "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" {
		return errors.New("execution requires one raw ssh-ed25519 host public key without a comment")
	}
	return nil
}
