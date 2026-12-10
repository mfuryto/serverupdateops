# ServerUpdateOps v0.1.0 release notes

Historical notes for the first standalone release.

ServerUpdateOps manages security assessment and approved Linux updates
over SSH. The release target is Linux amd64, qualified on Debian 12 and
Ubuntu 24.04 LTS. The controller runs as a regular user with OpenSSH and
stores inventory, approvals, and evidence locally.

## Included workflows

- Register Debian and Ubuntu hosts, import inventory, and discover hosts
  through direct SSH or one bastion. Browse inventory in the terminal UI.
- Assess APT candidates and Debian or Ubuntu advisories. Review exact
  package plans, roll out approved changes canary first, and reconcile
  interrupted runs.
- Inventory Docker and Compose, compare platform image digests, and roll
  out an approved Compose service with health checks and rollback.
- Assess OCI images with an offline Trivy database and inspect CycloneDX
  SBOMs. Compare Linux configuration baselines and run read-only checks
  within configured maintenance windows.

## Before you enable write operations

Start with discovery and assessment on a disposable or staging host.
[APT execution](update-plans.md) requires a separately deployed scoped
helper and exact artifact approval. [Compose execution](compose-rollout.md)
requires access to the Docker daemon and the registered project files.
Capture application-specific backup and recovery steps before deploying
changes that can affect persistent data.

APT assessments use cached metadata. Vulnerability coverage depends on
the configured sources and their freshness. Central mode is experimental
and outside the standalone release scope.

## Release assets

The Linux amd64 archive includes the CLI, the separately deployed APT
helper, a CycloneDX SBOM, the corresponding source, and license notices.
Verify a signature over the external SHA-256 manifest using an independently
trusted release key before extracting the archive. See the
[qualification and publication procedure](qualification.md).

ServerUpdateOps is distributed under [GPL-3.0-only](../LICENSE).
