# Container image and SBOM evidence

Phase 7 starts with local CycloneDX JSON inspection. Review an SBOM or
CycloneDX document with vulnerability observations on the controller.

```sh
serverupdateops sbom inspect sbom.cdx.json
serverupdateops image assess "$PLATFORM_MANIFEST_DIGEST" findings.cdx.json
```

Both commands accept `-` for standard input. An explicit path must point to a
regular file and its final component cannot be a symlink. The commands do not
run an image, contact a registry, invoke a scanner or update its databases.

The Go parser accepts the supported subset of CycloneDX JSON 1.4–1.7. The
report shows the SHA-256 of the exact document bytes, the declared document
timestamp, the root component, named components with available versions and
PURLs, and reported vulnerability entries. Component references must be
unambiguous and point to components in the document. Unsupported document
versions, duplicate JSON fields, trailing data, unsafe control characters,
oversized inputs and unresolved finding references are rejected.

| Evidence status | Meaning |
| --- | --- |
| `not_provided` | The CycloneDX document has no vulnerability section. |
| `none_reported` | The document contains an empty vulnerability section. |
| `findings_reported` | The document contains vulnerability observations. |

An empty report does not establish scan coverage. Reported ratings and
analysis states are evidence supplied by the document producer.
`database_freshness` is `unknown` in this slice. The image command requires
a CycloneDX container root and a caller-supplied `sha256:` digest. It records
that digest as a declaration. The file hash identifies the CycloneDX input
and provides no cryptographic binding to the image manifest. Keep the
source report and verified platform manifest together for review.

Both [Trivy](https://trivy.dev/docs/latest/guide/supply-chain/sbom/) and
[Grype/Syft](https://oss.anchore.com/docs/architecture/grype/) support
CycloneDX workflows. Common-format fixtures cover the initial reader.
Selection and invocation of a scanner, platform binding, offline database
freshness, and comparing scanner coverage on the same image corpus remain
later work in phase 7.
