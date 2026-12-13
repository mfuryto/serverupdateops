# Contributing

Write source, documentation, interface text and development records in English.
Work in `staging` and request review against its exact commit and CI results.
After approval, fast-forward `main` and verify both remote branches point
at the reviewed commit. Set the source build version in
`internal/webui/build.go` before promotion. See the [release checklist](docs/qualification.md).

Use disposable infrastructure, synthetic data and sanitized fixtures. Keep
credentials, keys, private infrastructure details and real host logs out of
Git and CI. Document behavior, security implications, failure cases and
verification evidence for each feature. Record new dependencies and associated
license and data terms before adoption.

Repository visibility changes and official releases require owner approval.
