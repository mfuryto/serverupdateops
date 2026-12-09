# Roadmap and acceptance gates

Each implementation phase requires automated acceptance evidence, a threat
review, documented limitations, and resource measurements where relevant.
Use disposable Debian and Ubuntu VMs, local registries and synthetic fixtures.
Exercise the public CLI/TUI routes as well as underlying adapters.

| Phase | Priority and exit evidence |
| --- | --- |
| 0. Design | Review the upstream assessment, architecture, threats, budgets and open decisions. Owner approves before application foundation starts. |
| 1. Foundation | Versioned configuration, shared core, CLI/TUI skeleton, transactional state and read-only CI. Verify atomic writes, version migrations, corrupt-state reporting, backup/restore, redaction, concurrent access and nonzero error statuses. |
| 2. Inventory and SSH | Register diverse Debian/Ubuntu hosts, tags, groups and bastion routes. Verify IPv4/IPv6, discovery without elevation, unreachable host, changed key and authentication failure. Reject injected arguments, terminal escapes, oversized output and unapproved commands. |
| 3. APT assessment | Validate native candidate, origins, holds, pins, architecture, backports and security-only scope. Demonstrate distinct metadata refresh, disk/lock/interrupted-state reporting and separate approval for removals. Include EOL/unsupported classification. |
| 4. Controlled updates | Verify plan drift, expiry and privilege denial before mutation. Exercise failed canary, interrupted SSH, ambiguous remote state, two conflicting jobs, rolling availability, reboot required and post-update health failure. Prove jobs are paused where state is unknown and that successful verification gates the next batch. |
| 5. Docker inventory | Resolve runtime and Compose membership, manifest platform and digest change. Exercise private registry auth with zero credential leakage in errors, logs and exports. |
| 6. Intelligence | Normalize Debian tracker JSON and Ubuntu OVAL fixtures and match installed package versions. Assert provenance, atomic activation, stale warnings and rejection of corrupt or replayed vendor and signed offline imports without losing the last good snapshot. |
| 7. Vulnerability assessment | Exercise vendor backports, a just-published advisory, unsupported coverage and an image SBOM. Show that successful remediation is followed by reassessment with evidence. |
| 8. Compose rollout | Update only approved services to the approved digest. Exercise unhealthy containers, reviewed vendor-specific updates, irreversible schema warnings and distinct authorization for data restore. |
| 9. Configuration assessment | Use versioned profiles, baseline and recheck. Test insufficient permission, missing evidence, failed remediation and successful post-remediation verification. |
| 10. Scheduling and reporting | Verify timezone/DST, blackout, expiration, event ordering and no overlapping jobs. Compare JSON and TUI outcomes and confirm redacted presentation and retention rules. |
| 11. Central deployment | Owner approves design first. Test role and approval separation, scoped worker credentials, lease recovery, idempotent submission, audit export and backup/restore. |
| 12. Qualification | Run [private binary qualification](qualification.md) for offline installation, upgrade, removal, checksums, SBOM and isolated rollout with failure injection. Qualify every advertised release and architecture before publishing. Owner authorizes packages and release. |

For any optional integration, test a supported local format, an unsupported
schema version and absent upstream software. Verify that ServerUpdateOps and the
upstream product remain independently usable and that imported evidence
retains its source, timestamp and coverage.

## Proposed measurable budgets

Baseline on a 2-vCPU Linux VM with 2 GiB RAM, SSD-backed state and local
synthetic SSH targets. Measure cold and warm runs separately. Record p50/p95,
peak RSS, CPU time, bytes transferred, retained data and scanner results.

| Workload | Target for qualification |
| --- | --- |
| Standalone CLI help, cold local invocation | p95 under 150 ms, peak RSS under 35 MiB |
| TUI local inventory, first usable view with 1,000 hosts | p95 under 500 ms, idle RSS under 80 MiB |
| Standalone inventory/discovery across 100 responsive fixtures | Under 120 s at 8 concurrent SSH sessions, controller RSS under 128 MiB |
| Read-only discovery on each fixture | Under 2 CPU seconds, at most 5 MiB combined captured output |
| Local records for 100 hosts at default 30-day retention | At most 1 GiB excluding feeds and explicitly retained artifacts |
| Optional scanner cache and process | Propose 2 GiB disk and 512 MiB peak RSS per scan where fixture coverage permits. Measure per adapter and make caps configurable. |

These are design targets. No performance measurements have been taken.

## Repository and CI/CD

Keep the repo private. Develop in `staging`, review the exact SHA and verify
the validation gates, then promote that SHA to `main` using a fast-forward.
Verify both branch tips after promotion. If branch tips diverge, reconcile in
`staging` and review again. GitHub's current plan does not enforce branch
protection for this repo. Treat promotion as an explicit owner-controlled
process and enable required checks and force-push protections when available.

Use read-only workflow permissions by default, with approvals disabled for
workflow tokens and commit-SHA-pinned Actions. Run formatting, lint, vet,
tests, race and parser fuzz tests on synthetic runners. Evaluate CodeQL or
an equivalent static gate, review dependency changes and run vulnerability,
secret and license scanning in CI. Use package lifecycle tests on disposable
Debian/Ubuntu images. Keep release signing and publishing separated from PR
execution. Require reviewed source SHA, reproducible-build checks, SBOM,
checksums and approval before signing and publishing immutable artifacts.
Review feature eligibility for private repositories. Use local checks where
GitHub plan limits prevent equivalent enforcement.

## Owner decisions

1. The owner approved Phase 0 and the Go and system OpenSSH direction.
2. The owner selected ServerUpdateOps. The CLI is named `serverupdateops`.
3. Confirm initial Linux release and architecture matrix. Start qualification
   with Ubuntu 24.04 LTS and Debian 12 on amd64, evaluate newer supported
   releases and arm64 against the same gates.
4. Choose acceptable scheduling defaults, audit retention, and external feed
   endpoints. Decide whether to support delegated root helpers alongside
   interactive elevation before enabling write operations.
5. Approve selected datasets, distribution terms, and any scanner or dependency
   bundled in packages. Keep a permanent project license pending approval.
6. Set the review policy for promotion with the current GitHub plan. Approve
   central mode and official releases separately.

Open technical risks include unsupported distro variants, feed correctness
and terms, end-to-end SSH cancellation during mutation, cross-controller
exclusion, APT solver drift, Compose flag parity, resource targets and a
recovery process that varies by service. Resolve each in its implementation
phase with fixture evidence before enabling the corresponding capability.
