# ServerUpdateOps v0.2.0

ServerUpdateOps now provides a local browser dashboard for inventory,
assessments and administrator-initiated maintenance on Debian and Ubuntu.
The controller uses system OpenSSH. The optional host agent handles approved
maintenance over SSH and opens no network listener.

- Register, test, edit and remove server inventory, including routes through
  a bastion. Run read-only assessments with the registered SSH account.
- Enroll, update and re-enroll the host agent from the browser with a verified
  host key and target administrator authorization. The controller selects
  the agent for the target architecture and userspace.
- Select individual APT updates or the complete list, review required
  additions to the selection, and explicitly approve phased updates when
  needed. Follow progress and inspect verified installed versions and receipts.
- Check Docker containers and Compose services together for image updates.
  Approve exact platform digests and verify the resulting image and health.
  Update selected services in one Compose stack from a single review.
- Match Debian and Ubuntu vendor advisories to installed OS packages and
  reassess after applying an available fix. Use offline Trivy with a recent
  database for image vulnerability and CycloneDX SBOM evidence.
- Track configuration drift against local baselines and schedule read-only
  assessments. The central API and worker remain experimental.

Compose agent updates require protected project inputs and supported,
health-checked services. A failed or rolled-back service stops a stack batch.
Image rollback requires a separate recovery procedure for data and migrations.

Download the signed archive for the Linux controller you use. The amd64,
arm64 and armv6 builds include companion agents for the other two
architectures. The Go source and CycloneDX inventory are included.

See the [installation and verification guide](https://github.com/mfuryto/serverupdateops/blob/v0.2.0/docs/install.md).
The v0.2.0 tag and checksum manifest use a new OpenPGP release key. Verify
the fingerprint through a trusted channel before using the download.

```text
2E3B E494 FE18 481C E6A1  9D56 D818 904D 7D0C 69C3
```
