# System architecture

## Components and contracts

The browser dashboard, CLI and TUI share Go application services with typed
inputs and versioned results. Platform and vendor details live in adapters.
Assessments record source, coverage, timestamp and diagnostics.

| Component | Responsibility and boundary |
| --- | --- |
| Inventory | Explicit host registration and import with preview. Stable IDs and validated OpenSSH routes with optional bastions. |
| SSH transport and discovery | Resolve targets from validated inventory. Discover OS, architecture, kernel, uptime, package manager, container capabilities, reachability and reboot markers with bounded read-only probes. |
| Linux package adapter | Use dpkg state and APT candidate/origin information. Track versions and architectures, holds, pins, repositories and support status. Keep metadata refresh visible as a distinct operation. |
| Container adapter | Discover Docker capabilities and read-only inventory. Bind Compose projects to canonical directory, project name and reviewed files. |
| Intelligence and assessment | Import versioned advisory datasets. Match Debian/Ubuntu distro, release, source package and distro-native versions. Scan container images by immutable digest. Collect configuration evidence using registered profiles. |
| Prioritization and planning | Show vendor severity, fix availability and incomplete evidence. Bind scoped approvals to exact package versions or image digests. |
| Authorization and orchestration | Validate local approval and enforce operation scope. Serialize agent writes per host, gate approved CLI APT rollouts on canary verification and record outcomes for reconciliation. |
| Verification and recovery | Compare baseline with package/image state, application health, advisories and configuration findings. Record reboot separately. Present recovery choices with data and migration risks. |
| Scheduling and reporting | Run read-only CLI jobs via operator-configured timers. Apply schedule windows and overlap checks and store versioned evidence. |
| Persistence and audit | Store configuration, inventory, plans, jobs, findings and evidence metadata locally. Persist operation intent before dispatch and state transitions after observations. |
| Browser, CLI and TUI | The local browser covers inventory, assessment and approved updates. The CLI offers scriptable commands and structured results. The TUI exposes inventory and discovery. |

## Standalone

The controller uses XDG paths with private, versioned files, stable locks and
atomic same-directory replacements. The controller can run as a regular user.
Read-only SSH probes use the registered SSH account. The dashboard listens on
loopback and can run as a systemd user service. It stores approvals and
evidence locally. Operator-scheduled assessment commands use a scoped local
identity. Standalone operation contacts the registered hosts, configured
repositories, registries and supported intelligence endpoints as required.

## Optional central deployment

The [central lab](central-deployment.md) runs read-only jobs with scoped mTLS
identities, lease recovery, audit export and journal backup/restore. The
production controller, multi-controller exclusion and centrally dispatched
writes are separate design and approval gates.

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

Agent forwarding remains disabled. The browser can use reviewed route-scoped
passwords held in memory. For reviewed APT plans the target administrator can
provision a root-owned helper and policy. For browser agent updates the
bootstrap uses either administrator sudo or an existing explicit root SSH
login. It installs a fixed authenticated RPC command. Remote authorization applies independently of the browser approval.

## Package transaction and reconciliation

Standalone browser deployments can opt into the [host agent](host-agent.md).
It uses SSH and a closed, authenticated RPC protocol for explicit operator
actions. The privileged bootstrap uses the target administrator's existing
authority.
Dispatched mutations run in transient systemd units with durable intent and
receipts. Inventory and read-only assessment continue to use direct SSH.
Review and approve the selected package scope in the browser. The agent
checks exact candidates and dependencies before applying changes. It reports
progress and later verifies the installed package versions and dpkg state.

Record installed and candidate versions, held and pinned packages, repository
origin, removals, replacements, downloads, available space, locks, interrupted
dpkg state, broken dependencies and planned restart impact. Treat simulation as
a preview. Refresh is explicit, and native package signatures remain enforced.
Bind plan approval to a digest of targets, versions, removals, health checks,
window and expiry. Re-simulate immediately before mutation. Stop if input,
resolution or conditions differ. Require separate explicit approval for removal,
reboots and distribution release upgrades.

The reviewed APT plan workflow runs a canary and gates later targets on
verification. Agent writes to a host are serialized. The controller records
intent before dispatch and requires reconciliation when the outcome is
unknown. Installation evidence, running service evidence and advisory
reassessment remain distinct. Broader multi-controller exclusion and reboot
orchestration require separate qualification.

## Docker and Compose

Use read-only Docker inventory first. Treat daemon socket access as privileged.
Record container IDs, Compose membership, runtime versions, platform, registry
references, observed and approved digests, health, and restart policy. Compare
registry manifests for the relevant platform. Show digest changes separately from
running-container status. Keep authentication in existing credential helpers and
avoid leaking secrets in errors. Scope redirects and limit response sizes.

Agent Compose updates require protected, root-owned project inputs. Each
service plan binds the project, rendered model fingerprint, source container
and platform digest. A stack operation reviews all selected services before
dispatch and verifies each before advancing. A failed or unresolved service
stops the remaining batch. Image rollback restores a previous image where
eligible. Persistent data recovery follows the application's own procedures.

## Vulnerability intelligence and configuration findings

Use Debian and Ubuntu vendor data for OS packages and optional offline Trivy
scanning for verified OCI content. CycloneDX import supplies an independent
evidence path. Packages installed outside dpkg require separate coverage.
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
