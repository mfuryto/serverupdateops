# Supported workflows

ServerUpdateOps runs on a Linux workstation. The browser dashboard covers
server assessment and maintenance. The CLI supports scripted workflows and
the terminal interface provides inventory and discovery.

## Available workflows

| Area | Current capabilities |
| --- | --- |
| Local foundation and inventory | Versioned files, atomic writes, backups, explicit inventory, SSH host-key verification and a single bastion hop. The browser groups Overview, Packages and Containers by server and provides fleet-wide evidence and activity. |
| APT assessment and updates | Debian and Ubuntu package evidence, candidate and source freshness checks, complete list selection, version-specific scope checks, progress and installed-version receipts. The scoped helper workflow supports canary plans and reconciliation. |
| Vulnerability management | Debian tracker and Ubuntu OVAL evidence, signed offline feeds, package-version matches, reviewed APT remediation and a post-update advisory check. Trivy and CycloneDX cover separate container evidence workflows. |
| Docker and Compose | Read-only inventory, registry checks for the running platform, exact-digest approval, health checks and guarded rollback. The dashboard can update selected services in one Compose project sequentially. |
| Configuration and scheduling | Read-only profiles, saved baselines, verification after remediation, and operator-configured local assessment schedules, including read-only fleet checks in the dashboard. |
| Host agent | Optional enrollment over pinned SSH for browser-driven writes. Static Linux builds are available for amd64, arm64 and ARMv6, with automatic matching to the target. |
| Client updates | Update the workstation from a signed release, main or staging through the local dashboard service. |

## Coverage

Debian and Ubuntu vendor data covers packages recorded by dpkg. Python
inventory identifies additional installs where metadata is visible. Advisory
coverage and unavailable evidence are shown separately. Container updates
track eligible registry images for the observed platform. OCI scanning and
SBOM inventory have their own workflow.

See the [dashboard guide](browser.md) for browser workflows,
[host-agent requirements](host-agent.md) for server maintenance, and
[installation](install.md) for workstation setup and updates.
