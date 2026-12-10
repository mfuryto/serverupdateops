# Update plans and local approval

This guide covers the CLI workflow for an explicitly approved APT plan.
For selected-package updates in the browser, use the [host agent](host-agent.md).

Create a plan for one explicitly selected package on a registered host.

```sh
serverupdateops plan create --security-only debian-lab openssl:amd64
serverupdateops plan show FULL_SHA256
serverupdateops plan approve FULL_SHA256
```

Copy the full lowercase SHA-256 digest from the creation output. The
optional `--security-only` scope requires a fresh candidate source recognized
as the host's security pocket. The scope checks where the planned version is
advertised. It does not select a different version or bind a specific
downloaded artifact when several repositories advertise identical versions.

The planner consults the read-only assessment and requires a newer cached
candidate for an installed and unheld package in a healthy dpkg state. At least
one candidate source must be trusted by APT and fresh. A reported package
manager lock or a dpkg audit issue blocks planning. A fixed, unprivileged
`apt-get --simulate --no-remove --only-upgrade --no-download` call pins the
exact candidate and must confirm a single upgrade. Dependency changes,
removals, configuration of other packages, and an unsupported simulation
format produce no plan. The simulator is covered by the same SSH deadline
and output limits as assessment.

The plan binds its versioned action, inventory ID and route, package and
architecture, installed and candidate versions, priority, dated source
evidence, optional security scope and a 30-minute expiry. The digest hashes
the compact UTF-8 Go JSON encoding of the version 1 plan in struct field
order. Review commands validate the file against canonical storage and
recompute the digest. Plan files live under the private XDG state store.

Approval requires the exact digest and rechecks the inventory route,
candidate evidence and native simulation. If the route, versions or
provenance have changed, create a new plan. Expired plans and a controller
clock set before plan creation cannot be approved. A successful approval
records the controller's effective UID and timestamps atomically under the
state lock. Concurrent or repeated approval preserves the original record.
The local account and its administrative controls remain the trust boundary.

Plan creation and approval never execute the upgrade. The separate rollout
command dispatches the exact approved execution plan.

## Controlled rollout

Execution plans additionally bind the host's out-of-band Ed25519 public key
(without its comment), a staged archive's SHA-256 and a systemd service.

```sh
serverupdateops plan create --security-only --host-key "$HOST_PUBLIC_KEY" \
  --artifact-sha256 "$DEB_SHA256" --service example.service example-host example:amd64
serverupdateops plan approve "$PLAN_SHA256"
serverupdateops rollout run "$CANARY_SHA256" "$FOLLOWER_SHA256"
serverupdateops rollout status "$ROLLOUT_ID"
```

The first plan is the canary. Subsequent hosts apply sequentially after
verification of the preceding host. Each host has a separate exact approval.
The controller verifies the pinned host key, checks plan expiry and reruns the
read-only assessment and simulation before it saves dispatch intent and calls
the helper. Older plans without the execution fields remain reviewable.

Root provisions the helper directly or through the [enrolled installer](apt-helper-installation.md)
and stages an independently authenticated archive
at `/var/lib/serverupdateops/apt-artifacts/<sha256>.deb`. The helper is built
from `./cmd/serverupdateops-apt-helper` and installed as a root-owned executable
at `/usr/libexec/serverupdateops-apt-helper`. Use root-owned, non-group- and
non-world-writable parent directories and files. The helper reads this
root-owned policy at `/etc/serverupdateops/apt-rollout.json`:

```json
{
  "schema_version": 1,
  "allowed": [
    {
      "package": "example",
      "architecture": "amd64",
      "installed": "1.0",
      "candidate": "1.1",
      "artifact_sha256": "<64 lowercase hexadecimal characters>",
      "service": "example.service"
    }
  ]
}
```

Authorize only the no-arguments helper invocation for the intended SSH user.
For example, a sudoers rule for a dedicated user named `maintenance` is:

```sudoers
maintenance ALL=(root) NOPASSWD: /usr/libexec/serverupdateops-apt-helper ""
```

To require interactive sudo authentication in the local browser, use the same
command-specific rule with `PASSWD`:

```sudoers
maintenance ALL=(root) PASSWD: /usr/libexec/serverupdateops-apt-helper ""
```

Install the current helper on the target before using this mode. The browser
requires exact rollout confirmation. Sudo
authenticates the invoking account for the helper without using or updating a
cached sudo timestamp. The controller waits for the helper to signal
readiness before it writes the transaction. The default sudo prompt must be
overridable with `sudo -p`. Multi-factor or custom challenge-response sudo
policies are outside this flow. A failed or interrupted dispatch is still
subject to the normal reconciliation rules.

The helper serializes transactions on the target and persists its own receipt
before invoking APT. It checks the exact staged artifact, healthy installed
baseline, native version ordering, and policy. A version 3 APT hook checks the
resolved archive, version, architecture and complete action list before dpkg
runs. Only local acquisition methods are exposed for this invocation.
Removals, additional packages, downgrades, reboot and release upgrades are
outside the execution scope. Root owns package scripts and installed APT
configuration as part of the remote trust boundary.

The helper verifies the installed version and dpkg audit, and checks that the
approved service is active with a new systemd invocation. A reboot-required marker stops the rollout for review. The service must
already be active and the package must start a new invocation during its own
upgrade. These observations do not establish the running binary's version, a
CVE fix, or application-level health.

If delivery or outcome is uncertain, the controller records `unknown` and
stops. A process killed before saving the result leaves `dispatching`. Run
`serverupdateops rollout reconcile ID` to read the helper's durable evidence
and recheck successful package and service verification. Reconciliation
never repeats a mutation. Once the interrupted member is verified, use
`serverupdateops rollout continue ID` to explicitly advance. If the helper
has no authoritative completion record, state stays unknown and requires
operator investigation of local package history and the root-owned receipt
at `/var/lib/serverupdateops/apt-transactions/transactions.json`. Failed
verification also stops the rollout. Neither controller nor helper rolls
back or retries a possibly started mutation. The JSON journals are bounded
by the private store's size limit and fail closed when full.
