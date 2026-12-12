# Third-party inventory and review

ServerUpdateOps uses the toolchain declared in [go.mod](../go.mod) and the Go standard
library. The controller, agent and bundled helpers have no external Go modules. The Linux
persistence adapter uses kernel file locking and atomic rename. The pinned CI
actions run on GitHub-hosted Linux runners and are build-time dependencies.

| CI dependency | Version and terms | Purpose |
| --- | --- | --- |
| [actions/checkout](https://github.com/actions/checkout/tree/de0fac2e4500dabe0009e67214ff5f5447ce83dd) | v6.0.2, MIT | Fetch the source with a read-only token and disable credential persistence. |
| [actions/setup-go](https://github.com/actions/setup-go/tree/924ae3a1cded613372ab5595356fb5720e22ba16) | v6.5.0, MIT | Provision the declared toolchain without workflow caching. |

| Dependency | License or terms | Use |
| --- | --- | --- |
| [Go toolchain and standard library](https://go.dev/LICENSE) | BSD-style with associated third-party notices | Build the CLI and core. Record toolchain version and redistributable notices. |
| [OpenSSH](https://www.openssh.com/policy.html) | Component-specific permissive terms | Use the distro-provided executable. |
| [APT](https://salsa.debian.org/apt-team/apt) and [dpkg](https://salsa.debian.org/dpkg-team/dpkg) | Review upstream copyright notices and GPL terms | Invoke distro-provided tools. |
| [Docker CLI](https://github.com/docker/cli) and [Compose](https://github.com/docker/compose) | Apache-2.0 repository metadata | Optional external executables. Audit version compatibility and daemon privileges. |
| [Trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 source metadata. Dataset terms and attribution need separate review. | Optional external scanner. |
| [Debian security tracker](https://security-tracker.debian.org/tracker/) and [Ubuntu security data](https://ubuntu.com/security/oval) | Verify terms, format, redistribution and attribution of each selected feed | Vendor advisory feeds. |
| Linux Secret Service and `secret-tool` (`libsecret-tools` on Debian and Ubuntu) | Desktop keyring and distribution package | Optional runtime dependencies on the workstation running the dashboard. Required for **Save in Linux keyring**. The keyring must be available to the dashboard's user session. See [setup](install.md#optional-save-server-passwords). |
| GnuPG `gpg` and `gpgv` | Distribution packages | Verify the pinned release signature before browser-based stable client updates. |
| Python 3 on the target | Distribution package | Read Python package metadata outside APT without importing installed packages. |
| Target systemd, sudo, and Python 3 | Distribution packages | Agent bootstrap, scoped RPC and transient maintenance units. |

Record resolved versions, origin, license, distribution model, reason,
transitive notices and data terms whenever a dependency is adopted. Generate
and review an SBOM before distributing any package. The project uses [GPL-3.0-only](../LICENSE).

VM validation uses the Ubuntu runner's QEMU, OVMF and cloud-image-utils
packages and downloads upstream Debian and Ubuntu cloud images for disposable
testing. These dependencies are confined to test environments. The workflow
does not redistribute images or tools. See [inventory and SSH discovery](inventory-and-ssh.md).

Registry metadata reads use the Go standard library.
The supported wire formats follow the [OCI Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md),
[OCI image index](https://github.com/opencontainers/image-spec/blob/main/image-index.md),
[Distribution token authentication](https://distribution.github.io/distribution/spec/auth/token/),
and the [Docker credential helper protocol](https://docs.docker.com/reference/cli/docker/login/).
Credential helpers are supplied by the operator and are never bundled.

Image assessment uses an optional, preinstalled Trivy executable for local OCI scans.
The controller supplies a pre-fetched schema 2 database on demand. See
[container image and SBOM evidence](image-assessment.md) for staging and
freshness policy. Syft and Grype are optional comparison tools for tests.
