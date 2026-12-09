# Third-party inventory and review

Phase 0 ships documentation only. No third-party source, package, workflow
action, vulnerability dataset or redistributable binary is included.

| Candidate | License or terms to review | Intended use |
| --- | --- | --- |
| [Go toolchain and standard library](https://go.dev/LICENSE) | BSD-style with associated third-party notices | Build the CLI and core. Record toolchain version and redistributable notices. |
| [OpenSSH](https://www.openssh.com/policy.html) | Component-specific permissive terms | Use the distro-provided executable. |
| [APT](https://salsa.debian.org/apt-team/apt) and [dpkg](https://salsa.debian.org/dpkg-team/dpkg) | Review upstream copyright notices and GPL terms | Invoke distro-provided tools. |
| [Docker CLI](https://github.com/docker/cli) and [Compose](https://github.com/docker/compose) | Apache-2.0 repository metadata | Optional external executables. Audit version compatibility and daemon privileges. |
| [Trivy](https://github.com/aquasecurity/trivy), [Grype](https://github.com/anchore/grype), [Syft](https://github.com/anchore/syft) | Apache-2.0 source metadata. Dataset terms and attribution need separate review. | Candidate optional scanners. |
| [Debian security tracker](https://security-tracker.debian.org/tracker/) and [Ubuntu security data](https://ubuntu.com/security/oval) | Verify terms, format, redistribution and attribution of each selected feed | Candidate vendor intelligence. |
| TUI framework and embedded persistence | Candidates deferred to Phase 1 | Compare footprint, platform support, migration and maintenance cost before adoption. |

Record resolved versions, origin, license, distribution model, reason,
transitive notices and data terms whenever a dependency is adopted. Generate
and review an SBOM before distributing any package. Project licensing remains
an owner decision.
