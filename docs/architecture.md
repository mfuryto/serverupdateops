# Proposed system architecture

## Components and contracts

Use a shared Go core with typed inputs and versioned results. Presentation calls
the same use cases from the CLI or TUI. Keep platform and vendor details in
adapters. Each assessment reports source, coverage, timestamp and diagnostics.

| Component | Responsibility and boundary |
| --- | --- |
| Inventory and policy | Explicit host registration and documented import with preview. Stable IDs, OpenSSH aliases, IPv4/IPv6, groups, tags, environment and observed status. Apply the most restrictive applicable policy and report conflicts. |
| SSH transport and discovery | Resolve targets from validated inventory. Discover OS, architecture, kernel, uptime, package manager, container capabilities, reachability and reboot markers with bounded read-only probes. |
| Linux package adapter | Use dpkg state and APT candidate/origin information. Track versions and architectures, holds, pins, repositories and support status. Keep metadata refresh visible as a distinct operation. |
| Container adapter | Discover Docker capabilities and read-only inventory. Bind Compose projects to canonical directory, project name and reviewed files. |
| Intelligence and assessment | Import versioned advisory datasets. Match Debian/Ubuntu distro, release, source package and distro-native versions. Scan container images by immutable digest. Collect configuration evidence using registered profiles. |
| Prioritization and planning | Rank by vendor severity, exposure evidence, asset criticality, and fix availability. Record reasoning and uncertainty. Produce a canonical, expiring plan with explicit changes, expected artifacts, health checks and maintenance limits. |
| Authorization and orchestration | Validate local approval, enforce operation scope and acquire host leases. Monitor canaries and batch limits. Store state transitions and support reconciliation. |
| Verification and recovery | Compare baseline with package/image state, application health, advisories and configuration findings. Record reboot separately. Present recovery choices with data and migration risks. |
| Scheduling and reporting | Run synchronous CLI jobs via operator-configured systemd timers or cron. Apply timezone, window, blackout and overlap policy. Generate human and versioned JSON reports with redaction. |
| Persistence and audit | Store configuration, inventory, plans, jobs, findings and evidence metadata locally. Persist operation intent before dispatch and state transitions after observations. |
| CLI and TUI | Support scriptable exit statuses, machine-readable output and clear batch outcomes. Interactive views show stale and unknown states, per-target detail, review and explicit approval. |

## Standalone

Use XDG config, data, state and cache directories. Credential material stays in
OpenSSH, a hardware token, or an approved credential provider. Restrict state
directories and files to the owner. Use atomic same-directory replacement for
configuration and inventory, with backups and schema validation. Evaluate a
local embedded database for jobs and audit. Require transactional intent/event
writes, migration and restore tests, retention and explicit corruption handling
before patch capability. Stage and validate artifacts before activation.

The user can run read-only commands without elevation. No background service,
external database, container runtime or cloud account is required. Optional
schedules execute under an explicitly scoped local identity. CLI and TUI use
the same transaction and authorization paths. Default operation contacts only
explicit targets and approved intelligence endpoints. Usage telemetry is absent.

## Optional central deployment

Defer implementation until standalone is stable and the owner approves the
design. A self-hosted API and scheduler would call the shared core through
persistence, credential and authorization interfaces. Keep workers and API
identities scoped. Persist durable job intent, leases, approvals, events and
versioned inventory. Use authenticated TLS, role-scoped inventory and jobs,
separation of reviewer/executor roles, and operator-managed secret storage.
Define backup, tested restore, audit export and retention before enabling
write operations. An optional UI may use the same scoped API. The
[central deployment proposal](central-deployment.md) defines the first lab
slice and the design approval gate.

## OpenSSH and remote privileges

Prefer the system OpenSSH client for native config, known_hosts, agent and
hardware-backed identities, and ProxyJump. Pass typed arguments to the process
API and invoke a closed set of reviewed remote commands. User-controlled data
must never be executable shell source. Reject option-like aliases, bound output
and duration, classify failures, and strip terminal controls from output.
Treat the local SSH configuration and referenced proxy commands as operator
trusted. Enforce strict host-key checking. Managed jobs use noninteractive
authentication by default. The local browser can supply an explicit
per-operation password for the verified target route. Require out-of-band fingerprint confirmation before the operator
enrolls keys. Changed keys block jobs until explicitly reconciled. Revalidate
destination and host identity when executing a previously approved plan.

Keep agent forwarding and credential forwarding off unless a separately approved
design requires them. A read-only probe runs as the unprivileged login user.
Evaluate a versioned, root-owned, operation-specific helper or explicit
interactive elevation for write operations. A helper must validate the plan and
a restricted command schema, with its own root-owned configuration. Reject
arbitrary sudo shell execution and unrestricted passwordless sudo. The remote
authorization decision is independent of local confirmation.

## Package transaction and reconciliation

Standalone browser deployments can opt into the [host agent](host-agent.md).
It uses SSH and a closed, authenticated RPC protocol for explicit operator
actions. The privileged bootstrap requires existing administrator sudo.
Dispatched mutations run in transient systemd units with durable intent and
receipts. Agentless inventory and the reviewed plan workflows are also
available.

Record installed and candidate versions, held and pinned packages, repository
origin, removals, replacements, downloads, available space, locks, interrupted
dpkg state, broken dependencies and planned restart impact. Treat simulation as
a preview. Refresh is explicit, and native package signatures remain enforced.
Bind plan approval to a digest of targets, versions, removals, health checks,
window and expiry. Re-simulate immediately before mutation. Stop if input,
resolution or conditions differ. Require separate explicit approval for removal,
reboots and distribution release upgrades.

Use one active writer per host, canary first, then bounded availability-group
batches with a verification gate. Persist intent before dispatch and block
automatic retry of a possibly started mutation. After interruption, reconcile
native package history, locks and actual package state. Record ambiguous evidence
as unknown and pause dependent jobs. Evaluate host-side exclusion across multiple
controllers before enabling concurrent controllers. Verify package state and
service health before advancing. Reboot is a separately approved operation
followed by boot identity, package and service checks.

## Docker and Compose

Use read-only Docker inventory first. Treat daemon socket access as privileged.
Record container IDs, Compose membership, runtime versions, platform, registry
references, observed and approved digests, health, and restart policy. Compare
registry manifests for the relevant platform. Show digest changes separately from
running-container status. Keep authentication in existing credential helpers and
avoid leaking secrets in errors. Scope redirects and limit response sizes.

Plan a service subset by project, file inputs and platform digest. Render and
compare Compose inputs without persisting resolved secret values. Check external
dependencies and pre/post health. Execute approved pull and scoped recreate with
the approved digest and canary policy. Record previous image references for
recovery. Invoke vendor-specific migration, backup and recovery procedures only
through explicitly reviewed profiles. A prior image does not restore volumes or
reverse schema changes. Persistent data restoration requires distinct approval.

## Vulnerability intelligence and configuration findings

Prefer source-specific Debian and Ubuntu advisory information for host packages
and a maintained scanner interface for image and SBOM assessment. Evaluate Trivy
and Grype/Syft against the same fixture corpus before selecting an adapter.
Track provenance, source coverage, feed schema, fetch and generation time,
checksums and activation history. Download into staging, validate size,
integrity, schema and freshness, then atomically activate. Keep last known good
data and label stale or unsupported coverage. Pin acceptable signers where
supported. For offline transfer, verify a signed manifest against an
operator-trusted key and reject replay according to policy. Document upstream
terms before bundling any datasets. Never upload a managed inventory by default.

Preserve advisory identifiers, distro package equivalence, fixed version, scanner
version, severity source and evidence. Verify vendor backports with native
version semantics. New intelligence can trigger reassessment without a binary
release. Report unavailable, stale, not affected, vulnerable and verified
remediated as distinct states. Configuration profiles are versioned, read-only
by default and explicitly selected. Reassess after remediation.

## Optional interoperability

| Active project | Interoperability to evaluate |
| --- | --- |
| Faultlens | Import pre-update and post-update diagnostics, investigate failed maintenance, and correlate maintenance events with historical diagnostics. |
| UserDock | Import evidence for security assessment of users, groups, permissions, privileged access and Samba. |
| Authward | Import authentication evidence and authentication security context. |

Use documented, versioned local data formats and interfaces. Agree on the
schema and transport with each upstream project before implementing an adapter.
Track provenance, collection time and coverage, and report missing or
unsupported evidence separately from confirmed findings. Keep credentials and
unnecessary sensitive details out of exchanged records.

Each product must remain independently usable. Keep integrations opt-in,
with no mandatory dependencies between repositories. The upstream projects
own their respective diagnostic, account-management and authentication
capabilities. ServerUpdateOps correlates their evidence with maintenance operations
and avoids duplicating functionality they maintain.

Sambactl is archived and discontinued. UserDock supersedes it. Sambactl is
excluded from integrations and dependencies.
