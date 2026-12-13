# Runtime requirements and dependencies

ServerUpdateOps uses the toolchain declared in [go.mod](../go.mod) and the Go standard
library. The controller, agent and bundled helpers have no external Go modules.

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
| Git, curl and flock | Distribution packages | Build and verify branch-based client updates. |
| Python 3 on the target | Distribution package | Read Python package metadata outside APT without importing installed packages. |
| Target systemd, sudo, and Python 3 | Distribution packages | Agent bootstrap, scoped RPC and transient maintenance units. |

Registry metadata reads use the Go standard library.
The supported wire formats follow the [OCI Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md),
[OCI image index](https://github.com/opencontainers/image-spec/blob/main/image-index.md),
[Distribution token authentication](https://distribution.github.io/distribution/spec/auth/token/),
and the [Docker credential helper protocol](https://docs.docker.com/reference/cli/docker/login/).
Credential helpers are supplied by the operator and are never bundled.

Image assessment uses an optional, preinstalled Trivy executable for local OCI scans.
The controller supplies a pre-fetched schema 2 database on demand. See
[container image and SBOM evidence](image-assessment.md) for setup and
freshness policy. Syft and Grype are optional comparison tools for tests.
