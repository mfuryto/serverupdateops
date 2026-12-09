# Container image and SBOM evidence

## Scan a verified OCI image

Install Trivy from a trusted source and prepare its database cache separately.
ServerUpdateOps uses the Trivy executable on the controller's PATH. The
database directory must contain `metadata.json` and `trivy.db` from the same
completed, trusted download.

```sh
trivy --cache-dir "$DB_CACHE" image --download-db-only
serverupdateops image scan --db-dir "$DB_CACHE/db" "$PLATFORM_MANIFEST_DIGEST" "$OCI_LAYOUT" > assessment.json
```

Use an OCI image layout directory with the requested platform manifest listed
directly in `index.json`. The digest must identify that manifest. Linux OCI
and Docker schema 2 manifests with local tar or gzip tar layers are supported.
The controller verifies the manifest, config and each layer by digest and
declared size. It also verifies the uncompressed layer digests in the image
config. A private, single-image layout containing these verified bytes is
passed to Trivy with the exact manifest digest. The scan reads this copy
without running the image or accessing Docker or a registry. Trivy runs with
offline mode, database updates, version checks and telemetry disabled, and a
private cache and working directory.

The assessment records the verified platform, manifest and config digests,
scanner version, database hashes, and normalized findings. The
`cyclonedx_json` string contains the exact SBOM and vulnerability document
returned by Trivy. Its SHA-256 appears in `evidence.document_sha256`. To
recover the exact CycloneDX bytes from the JSON assessment, use
`jq -j '.cyclonedx_json' assessment.json > image.cdx.json`.
The scan covers OS packages. An empty result describes what Trivy reported
within that scope.

The scanner uses Trivy vulnerability database schema 2. ServerUpdateOps
checks the publisher's `UpdatedAt` build timestamp, requires a database
younger than 48 hours at completion, and rejects timestamps over five
minutes ahead of the controller clock. The database and metadata are staged
together and hashed before and after the scan. Hashes identify the database
bytes used by the scanner. Database authenticity depends on how the
controller obtained the supplied cache. The assessment also retains
Trivy's `NextUpdate`, which is the publisher's suggested refresh time.

The private workspace holds a copy of the database and image and is removed
after assessment. The scan accepts a database of up to 2 GiB and up to
2 GiB of image layers, with a 6 GiB uncompressed layer budget, 256 layers,
an 8 MiB CycloneDX output limit, and an eight-minute total timeout.

## Inspect external CycloneDX evidence

```sh
serverupdateops sbom inspect sbom.cdx.json
serverupdateops image assess "$PLATFORM_MANIFEST_DIGEST" findings.cdx.json
```

These commands accept `-` for standard input or a regular file. The final
path component cannot be a symlink. The parser accepts the supported subset
of CycloneDX JSON 1.4–1.7. Component references must be unique and resolve
within the document. Unsupported versions, duplicate JSON fields, trailing
data, unsafe control characters, and oversized inputs are rejected.

| Evidence status | Meaning |
| --- | --- |
| `not_provided` | The CycloneDX document has no vulnerability section. |
| `none_reported` | The document contains an empty vulnerability section. |
| `findings_reported` | The document contains vulnerability observations. |

Ratings and analysis states come from the document producer.
`image assess` records the caller's digest as a declaration and reports
database freshness as unknown. Use `image scan` for verified binding and
database age evidence.

## Scanner qualification

The optional integration test compares scanners on the same synthetic Debian
and Ubuntu OCI images. The images contain distro and dpkg metadata only.
The standard CI suite uses a subprocess fixture and checks command isolation,
database freshness and mutation, digest tampering, ambiguous selection,
external layer references and symlinks.

```sh
SERVERUPDATEOPS_TEST_TRIVY_DB="$DB_CACHE/db" \
  go test ./internal/imageassessment -run '^TestRealTrivyOCI$' -count=1 -v
```

To include the alternate scanner in that test, set
`SERVERUPDATEOPS_TEST_ANCHORE_DIR` to an isolated directory containing
`syft`, `grype`, and a trusted, preloaded Grype cache under `db/`.
The comparison scans the same package records and leaves database refreshes
outside the scan. The test also reassesses a distinct replacement manifest
after removal of the synthetic OpenSSL package record.

[Trivy's OCI input](https://trivy.dev/docs/latest/target/container_image/)
and [offline database controls](https://github.com/aquasecurity/trivy/blob/main/docs/guide/configuration/db.md)
allow a single scanner invocation to produce both the SBOM and findings.
[Syft and Grype](https://oss.anchore.com/docs/architecture/grype/) provide
separate cataloging and matching steps with their own database. The adapter
uses Trivy to keep the initial OS package workflow to one scan and one
database.

On 2026-12-09, Trivy 0.77.0 and Syft 1.57.2 cataloged the fixture
packages. Trivy and Grype 0.122.1 each reported 48 findings for the
Debian OpenSSL package record. Trivy reported 50 and Grype reported 51
for the Ubuntu record with the databases used in that run. These counts
reflect those database snapshots and matching behavior. The comparison
does not establish which scanner has broader coverage.
