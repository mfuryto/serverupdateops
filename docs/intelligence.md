# Offline vulnerability intelligence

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

This initial phase 6 slice starts with pre-normalized bundles. Vendor feed
acquisition, normalization, scheduling, and matching advisories to installed
packages remain future work.
