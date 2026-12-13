# Threat model

Assets include SSH identities, target inventory, admin authority, approval
records, package/image integrity, service availability and audit evidence.
Trust boundaries are operator to local client, client to SSH host, host to
package repositories and registries, data importer to intelligence sources, and
contributor to CI. A managed host can fabricate evidence about itself. Neither
a successful SSH connection nor an intact local log proves host integrity.

| Threat or failure | Controls and verification targets |
| --- | --- |
| SSH interception or changed host key | Strict known_hosts validation and out-of-band enrollment. Test unknown and changed keys against disposable sshd fixtures. |
| Compromised host, malicious output or parser injection | Closed command catalog, typed validation, bounded output and deadlines, schema validation and terminal sanitization. Fuzz payloads and reject truncation as incomplete evidence. |
| Theft of keys, tokens or registry credentials | External credential providers, private permissions, no forwarding by default, secret-free logs, rejection of credential-bearing URLs in exported records. Verify redaction with synthetic canaries. |
| Local unauthorized execution or privilege escalation | Per-operation approval, host-side privilege checks, root-owned delegation and explicit locks. Reject interactive or remote shells outside the approved command catalog. |
| Plan substitution, drift or expiry | Canonical plan digest, bound target identity and actions, expiry, and fresh preflight. Compare resolved versions, changed Compose configuration and new removals before any mutation. |
| Compose drift or ambiguous deployment | Bind approval to the project, model, source container and exact manifest. Recheck remotely before scoped recreate, record dispatch before mutation, and reconcile interrupted operations before rollback. |
| Substituted image, scanner database, or detached SBOM | Verify platform manifest, config, layers and uncompressed layer digests before a private offline scan. Record exact SBOM and database hashes and require recent database metadata. Treat the installed scanner and provisioned database origin as trusted controller inputs. |
| Malicious update source or poisoned intelligence | Native signature verification, signed bundle manifests, pinned trusted signers, bounded parser and last-known-good activation. Test invalid signatures, corrupt snapshots and replay. |
| Partial rollout, service outage or SSH loss | Availability groups, canaries, verified batch progression, durable write-ahead intent and explicit unknown state. Never replay mutation based only on transport failure. |
| Audit tampering and inventory exposure | Private state, append-oriented events, bounded retention, redacted exports, verified backup and restore. Local administrators retain the ability to modify local storage. Evaluate independently retained audit copies for central mode. |
| Scheduler abuse and clock drift | Scoped schedules and approval expiry, blackout windows, timezone/DST tests and overlap prevention. Record actor, requested window and effective timestamps. |
| Build supply chain or CI credential misuse | Isolated CI, least-privilege tokens, immutable action references, no production secrets and reviewed release promotion. Verify dependency and artifact provenance independently. |
| Unsafe rollback or irreversible migration | Reviewed recovery steps, backup prerequisites, separate authorization to modify persistent data, and explicit irreversible-change warnings. |

Residual risks include compromised operator credentials, lost transports with
incomplete remote evidence, local root tampering, compromised trusted signers,
unreliable package simulations and application-specific data migrations.
Qualify operation under those failure modes before offering write capability.

## Local storage

The Linux adapter traverses directories using file descriptors without
following symlinks. It checks store and file ownership and permissions before
using them, rejects hard links and nonregular files, and bounds document reads.
A stable per-store lock serializes cooperating processes. Same-directory rename
keeps readers from seeing partial replacements. Explicit schema validation and
generic parser diagnostics prevent silent reset and avoid echoing raw input.

Recovery uses a validated local backup under the same lock. The local user,
root, the configured directory hierarchy and filesystem semantics remain
trusted. The current design offers file-level durability and makes no
multi-store transaction or tamper-evidence guarantee.

## Standalone browser interface

Treat the browser origin and operator workstation as separate boundaries.
The [dashboard security model](browser.md#security-boundary) restricts the
listener and Host header to loopback, checks request origins and requires
a bearer credential. The service stores its current access code in a
private runtime file. An operator can remember one browser profile using a
separate expiring bearer credential. The service stores its digest for
validation and revokes it on sign-out or replacement. The remembered
credential is accessible to code running within the dashboard's origin.
Treat the local account, browser profile and loopback origin as trusted.

Authenticated inventory changes validate entries and reject stale edits.
Route changes cannot redirect active or uncertain rollouts. Operations
preserve explicit approval for the reviewed package versions or images.
Test cross-origin requests, absent authorization, stale plans and
interrupted rollouts. Optional server passwords stay in tab memory or in
the desktop keyring. Saved passwords bind to the inventory registration
and verified SSH host key. OpenSSH receives the login password through a
one-use, same-user socket after verifying the host key. Sudo passwords are
scoped to elevation actions. APT sudo uses the exact helper command with
timestamp caching disabled and waits for the sudo prompt before sending
the password. The separate helper readiness signal gates the transaction.

An enrolled installer uses its own no-arguments sudo rule. It verifies the
digest, architecture and increasing sequence of a bundle signed by a
root-provisioned Ed25519 key and shares the root APT transaction lock.
The browser confirms the exact digest and independently pinned host key,
then checks the installed digest over that pinned route. The signing account
and root provisioning are trusted to approve code that will run as root.

The authenticated dashboard can update the installed workstation client
through a transient systemd user unit. The signed channel verifies the
release manifest with a pinned key. Branch channels build an explicitly
approved commit from the fixed HTTPS repository and abort if the branch
moves before the fetch. Browser and terminal installations share an update
lock. The browser checks the running executable and authenticated loopback
endpoint after restart. A failed activation attempts to restore the
previous client and companion agents.

## Standalone host agent

The controller selects a static binary matching the target CPU and checks
the companion file's ownership, permissions and build identity. It transfers
that binary over pinned SSH. The authorized bootstrap verifies the checksum
before installing the executable and the per-host enrollment key. The
enrolled account can use a fixed sudo RPC command. Explicit root SSH routes
invoke the fixed command directly and rely on the server's existing root
authentication policy. RPC requests carry a
recent authenticated envelope, and mutations use durable request IDs and a
serial worker. Treat the controller account, trusted binaries and target
administrator as privileged inputs. Review active or unresolved jobs before
replacing the executable or rotating enrollment.

APT simulation and exact installed-version checks keep the requested scope
explicit. Compose checks root ownership and write permissions for project
inputs, the effective model and the approved image digest. A health result
is separate from image identity and from application data recovery.

## Standalone Docker replacement

Registry tag listing remains repository-scoped and bounded. Only the
operator-reviewed registry authority receives credentials. A plan fixes the
platform manifest, image configuration digest, source container ID, SSH
host key and runtime configuration fingerprint. The controller saves
dispatch intent before mutation and blocks competing changes while the
outcome is unresolved. The target validates the candidate's runtime
settings before stopping the original. It retains the original container
and its writable layer. Docker socket access remains an administrative
trust boundary. Health verification establishes container health evidence. Application data compatibility still depends on the application.
