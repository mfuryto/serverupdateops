# Roadmap and acceptance gates

The product uses Go, system OpenSSH and local state. The primary operator
interface is the browser dashboard on a workstation. The CLI and TUI remain
available for discovery, scripted assessment and reviewed maintenance plans.

## Available workflows

| Area | Current capabilities |
| --- | --- |
| Local foundation and inventory | Versioned files, atomic writes, backups, explicit inventory, SSH host-key verification and a single bastion hop. The browser groups Overview, Packages and Containers by server and provides fleet-wide evidence and activity. |
| APT assessment and updates | Debian and Ubuntu package evidence, candidate and source freshness checks, complete list selection, version-specific scope checks, progress and installed-version receipts. The scoped helper workflow supports canary plans and reconciliation. |
| Vulnerability management | Debian tracker and Ubuntu OVAL evidence, signed offline feeds, package-version matches, reviewed APT remediation and a post-update advisory check. Trivy and CycloneDX cover separate container evidence workflows. |
| Docker and Compose | Read-only inventory, registry checks for the running platform, exact-digest approval, health checks and guarded rollback. The dashboard can update selected services in one Compose project sequentially. |
| Configuration and scheduling | Read-only profiles, saved baselines, verification after remediation, and operator-configured local assessment schedules, including read-only fleet checks in the dashboard. |
| Host agent | Optional enrollment over pinned SSH for browser-driven writes. Static Linux builds are available for amd64, arm64 and ARMv6, with automatic matching to the target. |
| Central lab | Experimental read-only controller and worker, with scoped mTLS, leases, audit export and journal backup/restore. The production design and any central mutations have a separate owner approval gate. |

## Review priorities

| Area | Acceptance evidence for further changes |
| --- | --- |
| Standalone operations | Repeat tests for stale plans, solver or model drift, lost SSH replies, conflicting jobs and failed health checks. Keep each rollout bounded to reviewed targets and exact approved changes. |
| Portability | Extend native testing beyond the Debian and Ubuntu amd64 VM matrix. Confirm enrollment, update, recovery and removal on representative physical ARM systems. |
| Coverage | Measure package and image advisory matching and record coverage for unsupported releases, unavailable sources and software installed outside the system package manager. |
| Performance and retention | Measure cold and warm invocation latency, memory, concurrent SSH throughput and retained state. Establish retention defaults from operator requirements and test rotations and restores. |
| Optional integrations | Use versioned local formats with provenance and coverage. Keep Faultlens, UserDock and Authward independently usable. |
| Central deployment | Qualify host-side exclusion, scoped worker authority, lost leases, backup and recovery before enabling any shared mutation workflow. |

## Resource targets

Use a 2-vCPU Linux VM with 2 GiB RAM, SSD-backed state and synthetic SSH
targets. Record p50/p95, peak RSS, CPU time, bytes transferred and retained
data for cold and warm runs. These figures are qualification targets.

| Workload | Target |
| --- | --- |
| Cold standalone CLI help | p95 under 150 ms and peak RSS under 35 MiB |
| First usable TUI inventory with 1,000 hosts | p95 under 500 ms and idle RSS under 80 MiB |
| Discovery across 100 responsive fixtures at eight concurrent SSH sessions | Under 120 seconds and controller RSS under 128 MiB |
| Read-only discovery per fixture | Under 2 CPU seconds and at most 5 MiB of captured output |
| Local records for 100 hosts over a 30-day measurement window | At most 1 GiB, excluding feeds and retained artifacts |
| Optional scanner | Target 2 GiB for its cache and peak RSS under 512 MiB per scan |

## Repository and releases

Develop on `staging` in the public repository. Review the exact commit and
verify CI before promoting it to `main` by fast-forward with owner approval.
Confirm both branches point to the reviewed commit after promotion.

CI uses read-only permissions, commit-pinned actions and disposable fixtures
for tests, race detection, fuzzing, dependency vulnerability checks and VM
qualification. Follow the [release qualification guide](qualification.md)
for reproducible artifacts, SBOMs, signing and published verification.
