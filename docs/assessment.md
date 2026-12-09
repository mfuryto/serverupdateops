# Upstream and technology assessment

Research snapshot recorded December 9, 2026. The repository name is available in
the owner's namespace and the repository is private. The public name collides
with [PatchLens](https://github.com/PatchLens), a Go dependency-update risk
product using patchlens.com. The owner selected ServerUpdateOps after documenting the collision.

Upstream links lead to documentation or source. Versions are release activity
observed during the review. License labels are upstream repository metadata
unless noted. Resource comparisons describe components and expected footprint.
No controlled benchmarks or licensing review for redistribution were performed.

| Product and activity | Architecture, platform, and required components | Assessment, updates, recovery, and integration decision |
| --- | --- | --- |
| [PatchMon](https://github.com/PatchMon/PatchMon), v2.1.8, AGPL-3.0 | Central platform with enrolled host agents, including Debian and Ubuntu. Agent reporting adds host footprint and server state. | Package patching and compliance overlap directly. [Agent reporting issue](https://github.com/PatchMon/PatchMon/issues/1277) illustrates a deployment dependency. Treat as a competing platform. Universal rollback and Compose parity were not verified. |
| [Vuls](https://vuls.io/docs/en/main-features.html), v0.43.0, GPL-3.0 | Local or SSH-driven scanner with local data and results, includes Debian and Ubuntu. Its offline mode covers these distributions. | Aggregates vendor advisory sources and has Docker coverage. It assesses, with patch execution and recovery outside the workflow. Consider an optional report importer. |
| [Trivy](https://github.com/aquasecurity/trivy), v0.77.0, Apache-2.0 | Standalone or client/server scanner, local cache/database, Linux filesystem and OCI targets, including Debian/Ubuntu packages. | Images, SBOMs, misconfiguration and CVEs. No fleet SSH, Compose rollout or rollback. Candidate container scanner with explicit cache freshness. [Scanner limits example](https://github.com/aquasecurity/trivy/issues/11876). |
| [Grype](https://github.com/anchore/grype) v0.122.1 and [Syft](https://github.com/anchore/syft) v1.57.2, Apache-2.0 | Standalone CLI tools, image/filesystem targets, package support includes Debian/Ubuntu. Scanner requires a vulnerability DB. | Separate SBOM production and matching, no SSH fleet or rollout. Consider importing SBOMs and optional Grype results. Preserve distro context across report formats, as illustrated by [channel loss](https://github.com/anchore/grype/issues/4004). |
| [Ansible](https://github.com/ansible/ansible), v2.22.1, GPL-3.0 | Controller CLI, SSH and commonly remote Python. Broad Linux support, including Debian/Ubuntu. | APT, reboot, health and Compose orchestration via modules and collections. Findings, approval and rollback semantics depend on playbooks. Consider inventory interchange later. |
| [Semaphore UI](https://github.com/semaphoreui/semaphore), v2.20.23, MIT | Controller, database and runners for Ansible and other tools. Host support and SSH follow the selected runner. | Scheduling and execution history, with CVE data, Compose and recovery delegated to tasks. Exclude as a default dependency. |
| [Canonical Landscape](https://documentation.ubuntu.com/landscape/), vendor-maintained | Hosted or self-hosted Ubuntu management platform with registered clients. Self-hosting adds server and persistent data services. | Ubuntu-specific package inventory, security visibility and rollout. No verified general Compose or Debian workflow. Comparable product for Ubuntu-heavy fleets. |
| [Foreman](https://docs.theforeman.org/), active repository, GPL-3.0 | Server and smart proxies, with SSH remote execution and optional Katello content management. Distribution and package-content support vary by plugin and deployment. | Provisioning, remote jobs and content lifecycle. Evaluate interoperability only if requested. Debian parity, Compose and automatic package rollback were not verified. |
| [Uyuni](https://www.uyuni-project.org/uyuni-docs/), 2026.08 docs, GPL-2.0 | Management server and optional proxies, managed clients use Salt. Client matrix includes Debian/Ubuntu subject to release. | Package channels, patches and CVE auditing. No equivalent standalone SSH/Compose workflow established. Exclude as a runtime dependency. |
| [Portainer](https://docs.portainer.io/), CE 2.45.4, Zlib repository metadata | Container management server, Docker endpoints via socket or agents. Distribution support follows Docker runtime support. | Stack management and health visibility. Commercial features vary by edition. No native APT fleet or universally safe rollback. Treat as a neighboring product. |
| [Komodo](https://github.com/moghtech/komodo), v2.3.4, GPL-3.0 | Core service and managed Periphery endpoints, with container runtime. | Container and Compose deployments, automation and status. [Registry lookup issue](https://github.com/moghtech/komodo/issues/1770) motivates explicit unknown results. No APT vulnerability or transaction workflow. |
| [Dockge](https://github.com/louislam/dockge), 1.5.0, MIT | Self-hosted Compose UI with Docker access, supports multiple instances. Release activity slower than repo activity. | Stack lifecycle and logs. No vendor CVE intelligence or host patch planning. Use upstream [security advisories](https://github.com/louislam/dockge/security/advisories) when evaluating deployment. |
| [Diun](https://github.com/crazy-max/diun), v4.34.0, MIT | Watcher near the runtime or registry, plus notification destination. | Registry image update notifications, useful as a signal. No SSH/APT, CVE matching, deployment or recovery. |
| [Renovate](https://github.com/renovatebot/renovate), v45.24.6, AGPL-3.0 | Hosted or self-hosted repository automation. Dependency managers include Docker and Compose. | Proposes version changes in source control. CI/GitOps executes and verifies rollout. Git reverts do not restore live application data. Complementary to host work. |
| [Lynis](https://github.com/CISOfy/lynis), 3.1.7, GPL-3.0 | Local Unix auditing script, with broader visibility under elevated privileges. Supports Linux including Debian/Ubuntu. | Configuration evidence, not a rollout or rollback engine. Optional report adapter. [Distribution data issue](https://github.com/CISOfy/lynis/issues/1833) illustrates coverage limits. |
| [OpenSCAP](https://www.open-scap.org/resources/documentation/), 1.4.6, LGPL-2.1 | Scanner and SCAP content. Coverage comes from distribution-specific profiles. Remote evaluation requires tooling and content. | XCCDF/OVAL checks and selected remediations. Import reports where profiles are verified, keep remediation opt-in. No Compose or general rollback. |

A standalone operator workflow with explicit OpenSSH targets, native package
planning and verification on the same evidence record is the differentiation
hypothesis. PatchMon, Vuls and Ansible overlap substantially. Validate the
hypothesis on Debian/Ubuntu fixtures and operator workflows before expanding.

## Language decision

| Area | Go | Rust | Python |
| --- | --- | --- | --- |
| Startup and memory | Native binary with runtime and garbage collector | Native binary with fine-grained allocation control | Interpreter startup and dependency imports affect footprint |
| Concurrency and processes | Contexts, goroutines, standard subprocess library | Threads or async runtime, std process API, more work for cancellation | Subprocess and asyncio available, cancellation and process lifetime still need care |
| SSH and packaging | OpenSSH subprocess, single compiled CLI | OpenSSH subprocess, native packaging, more ecosystem decisions | OpenSSH subprocess, native distro packaging or interpreter plus dependencies |
| Terminal and maintenance | Mature ecosystem, test and race tooling, no framework needed for CLI | Mature terminal libraries, stronger compile-time ownership, higher initial implementation cost | Mature terminal libraries, quick iteration, distro Python compatibility and dependency upkeep |

Choose Go for the initial CLI. Relative runtime performance is a hypothesis
until measured with equivalent workflows. Use the standard library and system
OpenSSH. A native SSH library would require explicit parity work for OpenSSH
configuration, known_hosts, jumps and hardware keys. Defer the TUI framework
until shared core interfaces stabilize. Faultlens and UserDock README reviews
support keyboard-first navigation, explicit evidence and scriptable CLI output.
Reuse interaction principles only. [Go subprocess documentation](https://pkg.go.dev/os/exec)
and [OpenSSH configuration manual](https://man.openbsd.org/ssh_config).
