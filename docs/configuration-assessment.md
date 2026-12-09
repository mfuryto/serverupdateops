# Read-only configuration assessment

Select a versioned profile for an explicitly registered SSH host.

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

The observation covers live kernel state as visible through the SSH session.
Persistence across reboot, saved baselines, drift comparisons and
remediation verification remain later phase 9 work.
