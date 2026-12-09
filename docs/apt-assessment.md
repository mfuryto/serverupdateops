# Read-only APT assessment

Assess one explicit Debian package on an inventory host.

```sh
serverupdateops apt assess debian-lab openssl
serverupdateops apt assess ubuntu-lab libssl3t64:amd64
```

The optional architecture suffix selects a concrete architecture. The remote
dpkg native architecture is used when the suffix is omitted. The command
honors the registered direct or single-bastion route and requires an
unprivileged remote login.

The fixed remote probe reads dpkg status with `dpkg-query` and consults the
existing native policy using `apt-cache policy`. It disables APT's on-disk
binary cache generation for this invocation. It does not refresh repository
metadata, download packages, simulate a transaction, install packages or
request elevation. The package selector is passed as data over SSH stdin.
The adapter preserves the discovery deadline and output limits.

Version 1 JSON reports the lookup architecture, the dpkg record when present,
its hold flag, APT's installed and candidate versions, candidate priority,
and whether the candidate appears in a cached package index. The
candidate relation uses dpkg version ordering, including epochs and
pre-release ordering. Raw repository locations and SSH diagnostics are omitted.

An installed version can also be the candidate when only the local dpkg
record is available. Missing candidate data and an equal candidate therefore
provide no assurance about metadata freshness, support status or security
coverage. A hold is reported independently of APT policy. Candidate priority
reflects native policy and does not predict what a dependency-solving
transaction would do. Conflicting observations fail the assessment so the
operator can retry after concurrent changes settle.

This first Phase 3 slice does not determine vendor or security pocket
provenance, support or EOL, cache freshness, dependency resolution, metadata
refresh, or disk and lock readiness. Those are separate acceptance items in
the [roadmap](roadmap.md).

The tests use synthetic policy evidence and separate OpenSSH fixtures,
including a route through a bastion. CI also assesses native APT in isolated
Debian 12 and Ubuntu 24.04 amd64 VMs with restricted networking.
