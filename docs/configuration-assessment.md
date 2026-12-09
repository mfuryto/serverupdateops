# Read-only configuration assessment

For a first evaluation on the current Linux machine, run this as an
unprivileged user.

```sh
serverupdateops config assess-local
```

This uses `linux-baseline@1` unless an explicit `--profile` is provided and
reports its source as `local-proc-sys`. The command reads live settings
directly, without local state initialization or SSH credentials.

For a remote evaluation, select a versioned profile for an explicitly
registered SSH host.

```sh
serverupdateops config assess --profile linux-baseline@1 HOST_ID
```

The Linux baseline profile reads three active kernel settings under
`/proc/sys` with the registered unprivileged OpenSSH account. Registered
bastion routes work through the existing discovery transport. The fixed
probe returns only recognized values and per-check evidence states.

| Setting | Expected |
| --- | --- |
| `fs.protected_hardlinks` | `1` |
| `fs.protected_symlinks` | `1` |
| `kernel.dmesg_restrict` | `1` |

The Linux kernel documents the
[link protection settings](https://docs.kernel.org/admin-guide/sysctl/fs.html)
and [kernel log restriction](https://docs.kernel.org/admin-guide/sysctl/kernel.html).
The profile reports `pass`, `fail`, `missing`,
`permission_denied`, or `unavailable` for each check. An inaccessible or
unrecognized setting has no observed value. An SSH or protocol error stops
the assessment. A successful command produces a schema-versioned JSON report
with host, profile and observation time.

## Capture and recheck locally

```sh
serverupdateops config baseline capture-local before
serverupdateops config baseline show before
serverupdateops config compare before
serverupdateops config verify before
```

A local baseline binds to a domain-separated digest of the machine identity.
The raw machine ID is excluded from reports. Comparison and verification
remeasure using the baseline's recorded source. Run local capture and recheck
within the same host environment; a cloned machine or namespace can share a
machine identity without sharing its active settings.

## Capture and recheck over SSH

```sh
serverupdateops config baseline capture --profile linux-baseline@1 before HOST_ID
serverupdateops config baseline show before
serverupdateops config compare before
serverupdateops config verify before
```

Capture stores a named, immutable baseline in private local state. Choose a
new name for a later snapshot. The baseline binds its profile version, host,
SSH destination and bastion. A route change requires a new baseline.
Compare and verify collect fresh observations through the stored profile.
They preserve the original baseline, including missing evidence, and report
a change only when both values were observed.

Verify reports `verified_remediated`, `still_failing` or
`insufficient_evidence` per previously failed check. The command exits zero
only when at least one prior failure was recorded and every such failure is
now passing. If checks still fail, evidence is incomplete, or no prior
failures were recorded, it exits one and prints the report. New failures on
other checks remain visible in the comparison and current assessment.

Both commands observe live kernel settings using the baseline source.
Remediation and verification of persistence across reboot are separate
operations.
