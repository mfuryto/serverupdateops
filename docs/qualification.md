# Private qualification

The review candidate is the exact Git SHA validated on the private staging
branch. The initial runtime matrix is Debian 12 and Ubuntu 24.04 LTS on
Linux amd64. Go builds for additional architectures can be checked
separately before adding them to the runtime matrix.

## Evidence collected in CI

| Check | Evidence |
| --- | --- |
| Reproducible local builds | Build the CLI and APT helper twice with the same Go toolchain and normalized build flags. Compare bytes across separate install paths. |
| Offline binary lifecycle | Run the previously approved standalone binaries in an unprivileged temporary prefix inside each restricted guest. Initialize inventory and state, replace both binaries with the candidate, load the existing inventory, restore state, and prove removal leaves state intact. |
| Integrity and component inventory | Generate a CycloneDX document from the candidate binaries and embedded Go build information. Sign fixture checksums with the temporary test key. Verify the signature and checksums in the guest, reject an altered manifest, and inspect the SBOM using the installed candidate. |
| Local, SSH and rollout behavior | Verify active local kernel evidence and baseline comparison in the guest. The SSH suite tests read-only evidence, then applies a signed synthetic APT upgrade with lost-reply reconciliation. The disposable Docker runner separately exercises digest-pinned Compose rollout, failed health and rollback. |
| Central lab | Exercise mutual TLS, scoped job submission, lease replacement, audit export and offline backup/restore. The loopback lab drives read-only job execution through an isolated SSH bastion. |

The guest lifecycle uses the approved reference
`32c495185498e0490849d2c1e0b26a00afac513a` as its upgrade source.
The fixture public key is transferred through the pinned test SSH route.
Artifacts and keys are kept in disposable test fixtures. These checks
qualify raw Go binaries for private review. Packaging, owner-controlled
release signing, publication and rollout on operator-selected infrastructure
have separate approval gates. Central APT and Compose execution require
their own qualification and authorization regardless of standalone tests.
