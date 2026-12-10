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
listener and Host header to loopback, requires an in-memory bearer code,
and checks request origins. Authenticated inventory changes use validated
local entries and reject stale edits. Route changes cannot redirect active
or uncertain rollouts. Connecting to the resulting route requires a
separate user action and SSH host-key verification. Scope browser-triggered
updates to the same saved plans and closed operations as the CLI. Approval
and execution require the full reviewed reference where applicable. Test cross-origin requests, malformed input, absent authorization,
stale or reordered plans, and interrupted rollouts. The user service stores its access code in a private runtime file. Optional passwords are
scoped to the reviewed SSH route and operation. Operators can keep their
password choices in tab memory until reload, closure, or manual clearing. OpenSSH obtains the login password through a
one-use, same-user socket after verifying the host key. APT sudo uses the exact
helper command with timestamp caching disabled. Wait for the sudo prompt
before sending the password and for helper readiness before sending the
transaction. The optional remembered entries stay in tab memory and are
scoped to the reviewed route and credential type. The local OS account, browser
environment, OpenSSH configuration and authenticated target remain trusted.

An enrolled installer uses its own no-arguments sudo rule. It verifies the
digest, architecture and increasing sequence of a bundle signed by a
root-provisioned Ed25519 key and shares the root APT transaction lock.
The browser confirms the exact digest and independently pinned host key,
then checks the installed digest over that pinned route. The signing account
and root provisioning are trusted to approve code that will run as root.

## Standalone host agent

The controller selects a static binary matching the target CPU and checks
the companion file's ownership, permissions and build identity. It transfers
that binary over pinned SSH. The authorized bootstrap verifies the checksum
before installing the executable and the per-host enrollment key. The
enrolled account can use a fixed sudo RPC command. RPC requests carry a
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
