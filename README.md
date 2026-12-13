# ServerUpdateOps

**Local Linux server patching and vulnerability management for Debian and Ubuntu.**

ServerUpdateOps gives you a browser dashboard for checking servers, updating
APT packages, and rolling out Docker and Compose images. It runs on your Linux
workstation, connects over OpenSSH, and keeps inventory, approvals, and update
evidence locally. An enrolled host agent handles approved changes.

![ServerUpdateOps server overview showing actionable security findings, available updates, and activity](docs/images/overview.png)

Screenshots use example servers.

## Install and use

1. Download a [signed Linux release](https://github.com/mfuryto/serverupdateops/releases/latest)
   and follow the [installation guide](docs/install.md).
2. Open the local dashboard at `http://127.0.0.1:8765/`. Add a server and test
   its SSH connection in the server editor.
3. Select **Check server** to view its assessment. Open **Host agent** to
   enable package and container updates on that server.
4. Open **Client updates** to update the workstation and optionally its
   enrolled host agents. Open **Help** beside **Sign out** for the dashboard
   manual. [See client update options](docs/browser.md#update-the-workstation-client).

The CLI is available for inventory, scripted assessment and approved plans.
The terminal interface provides inventory and discovery views.

## What you can do

| Area | Workflow |
| --- | --- |
| [Fleet and SSH](docs/browser.md) | Manage explicitly registered servers, connect through an optional bastion, and see the latest read-only checks across your fleet. |
| [APT updates](docs/apt-assessment.md) | Select packages, review exact versions and necessary dependencies, install updates and verify the installed versions. |
| [Vulnerability management](docs/intelligence.md) | Match vendor advisories to installed packages, review available fixes and reassess the advisory after installation. |
| [Docker and Compose](docs/docker-inventory.md) | Check running workloads for compatible images. Update one container or selected services in a stack at approved platform digests. |
| [Activity and recovery](docs/browser.md) | See progress, saved results and unresolved operations. Check an interrupted operation before retrying. |
| [Configuration and image evidence](docs/configuration-assessment.md) | Compare Linux settings against saved baselines. Use the separate [image-scanning workflow](docs/image-assessment.md) for OCI image evidence and SBOMs. |

![ServerUpdateOps Containers view showing grouped Compose services and standalone Docker containers](docs/images/containers.png)

## Compatibility and security

The Linux client and host agents support amd64, arm64 and 32-bit ARMv6 or
later. The managed workstation dashboard uses a systemd user service.
Debian and Ubuntu servers use OpenSSH for assessment. Host-agent enrollment
uses a verified SSH host key and administrator access through sudo or an
existing explicit root SSH login.

The dashboard listens on loopback. APT package versions and image digests
require explicit approval. Results distinguish installed versions, running
images, advisory reassessment and service health. SSH and sudo passwords can
be saved in the workstation's [desktop keyring](docs/install.md#optional-save-server-passwords).
See the [security model](docs/threat-model.md) and [runtime requirements](docs/dependencies.md).

## Project resources

- [Dashboard guide](docs/browser.md)
- [Supported workflows](docs/roadmap.md)
- [Architecture](docs/architecture.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## License

ServerUpdateOps is licensed under the [GNU General Public License, version 3](LICENSE)
(GPL-3.0-only).
