# Read-only APT assessment

Assess one explicit Debian or Ubuntu package on an inventory host.

```sh
serverupdateops apt assess debian-lab openssl
serverupdateops apt assess ubuntu-lab libssl3t64:amd64
```

The optional architecture suffix selects a concrete architecture. The remote
dpkg native architecture is used when the suffix is omitted. The command
honors the registered direct or single-bastion route and requires an
unprivileged remote login. Its fixed probe runs `dpkg-query`,
`apt-cache policy`, `apt-get indextargets`, and read-only diagnostics.
Package input travels over SSH stdin. The probe disables on-disk binary
cache generation and uses existing metadata. Metadata refresh is a distinct
operator action. Package mutation, dependency-solving transactions and
approval for removals belong to controlled updates.

## Evidence and security scope

The version 2 report includes the dpkg record and hold flag, APT's installed
and candidate versions, candidate priority, and native dpkg version ordering.
It joins candidate index rows to native APT index targets by their complete
description. The report omits repository URLs, index paths and raw SSH
diagnostics. Unknown or ambiguous joins cannot produce security eligibility.

The report recognizes the host's release-specific Debian security pocket
using Origin, Label and Codename. It recognizes the Ubuntu pocket using
Origin, Label, Suite and Codename. `security_sources` lists recognized cached
indexes for the lookup architecture independently of the package candidate.
`candidate_sources` records where the selected version appears. A newer
native candidate is marked as a `security_update_candidate` only when at
least one matching security index is trusted by APT and its Release metadata
is fresh. Holds and support status remain visible as independent evidence.
Security scope describes repository provenance and does not establish a CVE
fix or select an alternate version. ESM repositories are outside the current
security-pocket matcher. APT trust reflects the host's configuration, which
can include local trust overrides. The assessment does not reverify signatures
or pin vendor keys independently.

Metadata freshness uses the published Release `Date` and, when available,
`Valid-Until`. The controller's UTC clock is the reference. Metadata older
than seven days is stale, timestamps more than ten minutes in the future are
reported separately, and expired metadata is unusable for the security flag.
Absent or malformed dates produce unknown freshness. An installed-only
candidate does not prove a repository index exists. Release-date lookup
supports the standard `/var/lib/apt/lists` layout. Other layouts can produce
unknown metadata.

## Release support and readiness

The reviewed lifecycle snapshot covers Debian 11–13 and selected Ubuntu LTS
and interim releases. The report distinguishes standard maintenance, Debian
LTS, Ubuntu's entitlement-dependent extensions, end of the tracked coverage,
unknown releases and unsupported distribution IDs. Canonical's published
month-level cutoffs appear as `support_transition` in the cutoff month. The
report carries the upstream URL and snapshot review date. Lifecycle status
is release-level evidence. Package coverage, eligible architectures and paid
entitlements may differ. [Debian release lifecycle](https://www.debian.org/releases/)
and [Ubuntu security maintenance schedule](https://ubuntu.com/security/esm).

Readiness includes available space in KiB for the APT archive and dpkg
filesystems, dpkg audit status, and observed kernel locks for the APT lists
and dpkg lock files. A missing or inaccessible observation is unknown.
No lock observed is a point-in-time result. It neither reserves the lock nor
predicts disk space needed by a future transaction.

## Validation

Go tests cover pin priorities, Debian version syntax, holds, foreign and
architecture-independent packages, freshness cutoffs, release lifecycle
boundaries, redaction, and bastion transport. The CI VM matrix provisions
signed offline repositories in isolated Debian 12 and Ubuntu 24.04 amd64
guests. Fixture provisioning refreshes only those local sources. The
unprivileged application reads the native result and distinguishes fresh
and stale Release metadata without contacting an external repository.
