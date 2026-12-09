# Private qualification

The review candidate is the exact Git SHA validated on the private staging
branch. The initial runtime matrix is Debian 12 and Ubuntu 24.04 LTS on
Linux amd64. Go builds for additional architectures can be checked
separately before adding them to the runtime matrix.

## Evidence collected in CI

| Check | Evidence |
| --- | --- |
| Reproducible candidate | Build the compressed candidate twice from the same Git commit in separate build directories and compare the complete archives byte for byte. |
| Offline binary lifecycle | Run the previously approved standalone binaries in an unprivileged temporary prefix inside each restricted guest. Initialize inventory and state, replace both binaries with the candidate from the archive, load the existing inventory, restore state, and prove removal leaves state intact. |
| Integrity and component inventory | Generate a CycloneDX document from the candidate binaries and embedded Go build information. Sign the fixture manifest, including the compressed candidate digest, with the temporary test key. Verify the signature and the archive digest before extracting the candidate, check its contents, reject an altered manifest, and inspect the SBOM using the installed candidate. |
| Go vulnerability gate | Run a version-pinned govulncheck against the source and the declared Go toolchain. |
| Local, SSH and rollout behavior | Verify active local kernel evidence and baseline comparison in the guest. The SSH suite tests read-only evidence, then applies a signed synthetic APT upgrade with lost-reply reconciliation. The disposable Docker runner separately exercises digest-pinned Compose rollout, failed health and rollback. |
| Central lab | Exercise mutual TLS, scoped job submission, lease replacement, audit export and offline backup/restore. The loopback lab drives read-only job execution through an isolated SSH bastion. |

The guest lifecycle uses the approved reference
`32c495185498e0490849d2c1e0b26a00afac513a` as its upgrade source.
The fixture public key is transferred through the pinned test SSH route.
Artifacts and keys are kept in disposable test fixtures. Central APT and
Compose execution require their own qualification and authorization.

## Candidate archive

On a Linux amd64 build host, use the Go toolchain declared in `go.mod` and
GNU tar and gzip. From the repository, build an archive for the exact reviewed
commit in an existing private output directory:

```sh
tests/build-candidate.sh REVISION OUTPUT_DIRECTORY
```

The script builds only files tracked at the resolved commit, with module
downloads disabled. The archive contains the CLI, the separately deployed
APT helper, a CycloneDX SBOM, the project GPL license, Go distribution
notices, and `source.tar.gz` with the exact source and build scripts.
`BUILD-INFO` records the commit and toolchain. `SHA256SUMS` covers each
member. The builder installs no files and needs no signing or publishing
credentials. CI uses the same builder for both VM tests.
An operator should verify a signature over the archive digest using an
independently trusted key before extraction. The internal checksums verify
the extracted files against the archive manifest.

## Gates for the first public release

1. Verify CI on the exact candidate and record the archive digest and
   toolchain. Record the qualified platforms and known limitations.
2. Review Git history, Actions logs, and refs intended for public visibility
   for secrets, internal data, and third-party material. Review dependency
   vulnerability and license evidence. Resolve findings before publication.
3. Obtain owner approval for public visibility and the release scope.
   Establish the owner-controlled signing key and trusted public-key
   distribution. Fixture keys are for automated tests.
4. Promote the approved SHA to `main`, verify CI there, and reproduce
   the qualified archive. Sign its external digest from a separate
   trusted environment. Reserve the annotated `v0.1.0` tag for the
   approved first release. Publish the archive, external checksums,
   signature, and release notes together after owner release approval.
5. Verify the published signature and archive digest from a fresh
   consumer environment. Exercise offline installation, upgrade and
   removal on each advertised platform using the published bytes.
