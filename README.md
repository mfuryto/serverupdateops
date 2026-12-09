# ServerUpdateOps

**Agentless Linux patch management and security assessment for Debian and Ubuntu fleets.**

ServerUpdateOps uses your system OpenSSH client and keeps inventory, approvals,
and operational evidence on the controller. Use the CLI to discover hosts,
assess security updates and vulnerabilities, review an exact update plan, and
verify what happened after rollout. A terminal interface provides an
interactive inventory and discovery view.

## What it can do

| Workflow | Capabilities |
| --- | --- |
| [Inventory and SSH](docs/inventory-and-ssh.md) | Register hosts explicitly, import inventory, and discover Debian and Ubuntu systems through direct connections or a bastion. |
| [APT assessment and patching](docs/apt-assessment.md) | Compare installed and candidate package versions, identify security sources, and inspect cached metadata freshness. [Approved plans](docs/update-plans.md) support canary execution and reconciliation after interruption. |
| [Vulnerability management](docs/intelligence.md) | Match Debian and Ubuntu vendor advisories to installed packages. Import signed offline feeds when needed. |
| [Docker and Compose](docs/docker-inventory.md) | Inventory containers and Compose projects, compare platform-specific image digests, and [deploy approved digests](docs/compose-rollout.md) with health checks and controlled rollback. |
| [Image scanning and SBOM](docs/image-assessment.md) | Scan verified OCI image content with offline Trivy and inspect CycloneDX inventory and findings. |
| [Configuration drift and scheduling](docs/configuration-assessment.md) | Capture baselines, compare live settings, verify remediation, and [schedule read-only assessments](docs/scheduling.md). |

Verification records installation, the observed running version or image,
vulnerability reassessment, and service health as separate evidence where
available. Package and container write operations have separate prerequisites
and explicit approval steps.

## Quick start from source

Build on Linux with the Go version in [go.mod](go.mod). Run the controller as
a regular user with system OpenSSH. For the SSH example, configure
`debian-lab` as an OpenSSH alias for a disposable host, verify its host key
and enroll it in `known_hosts` through a trusted channel, and make sure the
login works with noninteractive authentication.

```sh
go build -trimpath -o ./serverupdateops ./cmd/serverupdateops
./serverupdateops config init
./serverupdateops state init
./serverupdateops inventory add debian-test debian-lab
./serverupdateops inventory discover debian-test
./serverupdateops apt assess debian-test openssl
```

These assessment commands use existing APT metadata and do not apply updates.
Open the inventory view with `./serverupdateops tui`. See the
[foundation guide](docs/foundation.md) for storage, backup, and restore.

## Local browser dashboard

Run `./serverupdateops web` on the workstation with SSH access to the
registered hosts. The [dashboard](docs/browser.md) opens on loopback port
8765 with an access code. It covers inventory, assessments, vendor data
refresh, and approved APT and Compose updates. Approval and rollout
require a separate maintenance code. A systemd user service can start
the dashboard at login.

## Compatibility and release status

The first standalone release targets **Debian 12** and **Ubuntu 24.04 LTS**
on **Linux amd64**. [Qualification](docs/qualification.md) covers repeatable
builds and disposable VM tests, including offline installation, upgrades,
and removal. Docker, Compose, and Trivy are optional tools for their respective
workflows. The central API and worker are experimental.

See [GitHub Releases](https://github.com/mfuryto/serverupdateops/releases) for
published versions and verification instructions when available.

## Project resources

- [Architecture](docs/architecture.md) and [threat model](docs/threat-model.md)
- [Roadmap](docs/roadmap.md) and [dependencies](docs/dependencies.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## License

ServerUpdateOps is licensed under the [GNU General Public License, version 3](LICENSE)
(GPL-3.0-only).
