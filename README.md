# ServerUpdateOps

**Linux patch management and vulnerability assessment for Debian and Ubuntu.**

ServerUpdateOps is a local web dashboard and CLI for assessing and updating
Linux servers. It uses your system OpenSSH client and keeps inventory,
approvals, and operational evidence on the controller. Inventory and read-only
assessments use the registered SSH account directly. The recommended browser
workflow installs a [host agent](docs/host-agent.md) for controlled APT, Docker,
and Compose updates. The agent receives authenticated requests over OpenSSH.
A terminal interface provides an interactive inventory and discovery view.

## What it can do

| Workflow | Capabilities |
| --- | --- |
| [Inventory and SSH](docs/inventory-and-ssh.md) | Register hosts explicitly, import inventory, and discover Debian and Ubuntu systems through direct connections or a bastion. |
| [APT assessment and patching](docs/apt-assessment.md) | Compare package versions and security sources, then update selected packages or the complete available list from the browser. Review additional installed packages required by APT, follow progress, and verify installed versions. [Approved plans](docs/update-plans.md) support canary execution and reconciliation. |
| [Vulnerability management](docs/intelligence.md) | Match Debian and Ubuntu vendor advisories to installed OS packages. Review an available APT fix, apply it through the host agent, and recheck the advisory. Import signed offline feeds when needed. |
| [Docker and Compose](docs/docker-inventory.md) | Check all tracked images on a host. Review exact platform digests for a Docker container or for selected services in one Compose stack, then verify each replacement. [Compose rollouts](docs/compose-rollout.md) support health checks and controlled rollback. |
| [Image scanning and SBOM](docs/image-assessment.md) | Scan verified OCI image content with offline Trivy and inspect CycloneDX inventory and findings. |
| [Configuration drift and scheduling](docs/configuration-assessment.md) | Capture baselines, compare live settings, verify remediation, and [schedule read-only assessments](docs/scheduling.md). |

Verification records installation, the observed running version or image,
vulnerability reassessment, and service health as separate evidence where
available. Package and container write operations have separate prerequisites
and explicit approval steps.

## Install on Linux

Download a signed Linux build for your workstation and follow the
[installation guide](docs/install.md) to verify the archive, install the
local dashboard service, and enroll a server. Each archive includes agents
for the other supported CPU architectures. Get the archives from the
[latest release](https://github.com/mfuryto/serverupdateops/releases/latest).

## Quick start from source

Build on Linux with the Go version in [go.mod](go.mod). Run the controller as
a regular user with system OpenSSH. For the SSH example, configure
`debian-lab` as an OpenSSH alias for a disposable host, verify its host key
and enroll it in `known_hosts` through a trusted channel, and make sure the
login works with noninteractive authentication.

```sh
CGO_ENABLED=0 go build -trimpath -o ./serverupdateops ./cmd/serverupdateops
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
8765 with an access code. Add a server in **Inventory** and open **Host agent**
at the top of **Packages** when you are ready to enroll it for browser updates.
Enrollment requires a verified SSH host key and administrator access through
sudo or an existing explicit root SSH login. For a controller and server with different CPU architectures,
[prepare matching companion binaries](docs/host-agent.md) so the controller
can send the right agent automatically. A systemd user service can start the
dashboard at login.

Use `serverupdateops-update main` or `serverupdateops-update staging` to
update the Linux workstation from the latest commit on that branch.
See the [one-time updater setup](docs/install.md#update-from-main-or-staging).

To save SSH or sudo passwords across sessions, install `secret-tool` and use
a Linux desktop keyring on the workstation. See
[optional password storage setup](docs/install.md#optional-save-server-passwords).

## Compatibility and release status

Development CI exercises **Debian 12** and **Ubuntu 22.04 and 24.04 LTS** in
isolated VMs. Host-agent enrollment supports **Linux amd64**, **arm64**, and
**32-bit ARMv6 or later** with a matching static binary. Docker, Compose,
and Trivy are optional tools for their respective workflows. The central
API and worker are experimental.

[ServerUpdateOps v0.2.0](docs/release-notes-v0.2.0.md) packages Linux
**amd64**, **arm64**, and **armv6** controller builds. Full guest lifecycle
qualification covers amd64. ARM binary smoke tests use CPU emulation. See
[qualification](docs/qualification.md) for the test scope.

## Project resources

- [Architecture](docs/architecture.md) and [threat model](docs/threat-model.md)
- [Roadmap](docs/roadmap.md) and [dependencies](docs/dependencies.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## License

ServerUpdateOps is licensed under the [GNU General Public License, version 3](LICENSE)
(GPL-3.0-only).
