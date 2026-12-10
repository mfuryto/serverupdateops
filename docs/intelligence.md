# Vulnerability intelligence

In the [browser dashboard](browser.md), fetch Debian and Ubuntu vendor
advisories and match them to the target's installed dpkg packages. Review
available APT fixes and reassess after an update. Host packages installed
by pip, in virtual environments, and by other independent package managers
are outside this host assessment. Use [container image assessment](image-assessment.md)
for a separate scan of supported image content.

## Import a signed offline snapshot

The `intelligence` commands accept normalized, signed snapshots from a trusted
publisher for a single Debian or Ubuntu release. Pin the publisher's Ed25519
public key for each feed using a separately authenticated source.

```sh
serverupdateops intelligence trust fixture-debian "$PUBLIC_KEY_BASE64"
serverupdateops intelligence import snapshot.json
serverupdateops intelligence status fixture-debian
```

The public key is the 32 raw key bytes in standard padded base64. Trust
registration is idempotent for the same key. A different key is rejected
for an existing feed. Key rotation requires a future workflow. Pass `-` to
import from standard input. An explicit path must name a regular file and
its final component must not be a symlink.

## Bundle format

A bundle is a UTF-8 JSON object with three fields, each a standard padded
base64 string.

| Field | Decoded content |
| --- | --- |
| `manifest` | UTF-8 manifest JSON, at most 4 KiB |
| `payload` | UTF-8 advisory JSON, at most 1 MiB |
| `signature` | 64-byte Ed25519 signature of the exact decoded manifest bytes |

Sign the decoded manifest byte sequence directly with Ed25519. The bundle
limit is 1,536 KiB including the base64 and JSON envelope. Hash the exact
decoded payload bytes and the raw public key with SHA-256. Encode both
digests as lowercase hexadecimal. JSON field names are case-sensitive.
Unknown or duplicate fields, null values and trailing JSON values are rejected.

The manifest has these required fields.

| Field | Value |
| --- | --- |
| `schema_version` | Integer `1` |
| `feed` | Valid ServerUpdateOps label identifying a single publisher and release feed |
| `sequence` | Positive unsigned 64-bit integer, strictly increasing per feed |
| `distribution` | `debian` or `ubuntu` |
| `release` | 1–32 lowercase letters, digits, dots or hyphens, starting with a letter or digit |
| `signer_sha256` | SHA-256 fingerprint of the pinned public key |
| `payload_sha256` | SHA-256 digest of the decoded payload |
| `generated_at` | RFC 3339 timestamp, nondecreasing per feed |
| `expires_at` | RFC 3339 timestamp later than generation and activation |

The payload has `schema_version` set to integer `1` and an `advisories` array
of up to 8,192 entries. An empty array expresses an empty snapshot. Advisory
IDs and source package pairs must be unique within a snapshot.

```json
{
  "schema_version": 1,
  "advisories": [
    {
      "id": "FIXTURE-001",
      "source_package": "fixture",
      "status": "fixed",
      "fixed_version": "1:2.0-1",
      "severity": "high"
    }
  ]
}
```

Statuses are `affected`, `fixed`, `not_affected` and `unknown`. Include a
nonempty Debian-style `fixed_version` for `fixed`. Severity is `critical`,
`high`, `medium`, `low` or `unknown`.

## Activation and status

A snapshot is eligible for activation after the app verifies its signer,
signature, checksum, schemas, and freshness. Generation times more than
five minutes ahead of the local clock are rejected. The first activation
establishes the distribution and release for the feed. A later import must
preserve that scope and advance the sequence. Verification errors leave the
current snapshot in place. An expired snapshot remains readable and still
sets the minimum sequence for future imports. Corrupt stored snapshots block
activation until the local state is recovered.

The app stores key pins in its private configuration directory and replaces
each active snapshot atomically in its private state directory. Status
revalidates the stored bundle and prints its manifest, activation time,
advisory count and freshness (`fresh`, `stale` or `clock_skew`). Anti-replay
checks use the local stored snapshot and assume the state directory is
preserved and controlled by the operator.

## Vendor feeds and installed packages

Run an explicit refresh on the controller, then assess a registered SSH host.

```sh
serverupdateops intelligence fetch debian trixie
serverupdateops intelligence fetch ubuntu noble
serverupdateops intelligence vendor-status ubuntu noble
serverupdateops intelligence assess my-host
serverupdateops intelligence assess --feed fixture-debian my-host
```

Use the release codename for either distribution. Fetch uses fixed HTTPS vendor
origins and rejects redirects. It sends no inventory, package names or host
details. [Debian Security Tracker](https://security-tracker.debian.org/tracker)
publishes source package status and fixed versions in its JSON export.
[Canonical](https://documentation.ubuntu.com/security/security-updates/oval/)
publishes release-specific OVAL CVE files. ServerUpdateOps downloads these
when requested and does not ship the feeds.

Versioned vendor snapshots are separate from signed imports. They preserve
the exact download's SHA-256, source URL, fetch time and HTTP Last-Modified
when available. HTTPS authenticates transport. The vendor download digest
identifies the retrieved bytes. An independent publisher signature is
available through the offline import workflow. Fetches older than the
seven-day freshness limit or the active vendor revision are rejected.
A failed refresh leaves the previous snapshot readable. A snapshot can
become stale after activation and assessment surfaces that status. If the
source omits Last-Modified, freshness uses the fetch time and the status
has no source modification time. Downloads are capped at 128 MiB; decoded
Ubuntu OVAL is streamed with a 768 MiB limit. The normalized JSON and
compressed state also have size limits.

Assessment collects an unprivileged, bounded dpkg inventory over the
registered OpenSSH route. Debian tracker data and offline bundles match
source package name and source version, including binNMU distinctions.
Ubuntu's supported OVAL package checks match binary names and versions,
including Canonical's constant lists of binaries. Version comparisons use
Debian epoch, upstream and revision ordering. An OVAL existence-only rule
remains unknown. Compound conditions beyond the supported release and
package checks, including running-kernel and specialized platform checks,
are counted in skipped definitions. When OVAL identifies a fixed version,
access to that version can still depend on the host's subscription or APT
sources. Assessment does not evaluate update availability.

A result of `installed_version_at_or_above_fix` describes on-disk version
evidence. Runtime state, service health and package build provenance require
separate evidence. Third-party builds can share vendor names and versions.
Unmatched packages, missing feeds and skipped rules do not establish that
a system is free of vulnerabilities. `coverage` and `freshness` describe
how to interpret each assessment. See [container image and SBOM evidence](image-assessment.md)
for the separate image workflow.
