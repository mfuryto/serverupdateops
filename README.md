# ServerUpdateOps

ServerUpdateOps is a standalone Linux fleet security and patch management
project for explicitly registered Debian and Ubuntu hosts.

Discover → Assess → Prioritize → Plan → Patch → Verify

The local configuration and state foundation includes a scriptable CLI and an
interactive status view. Initial Phase 2 work adds explicit inventory
registration and read-only SSH discovery. The first Phase 3 slice adds
[read-only APT assessment](docs/apt-assessment.md) for explicitly selected
packages. Phase 4 adds [approved APT rollouts](docs/update-plans.md), with canary
verification and interruption reconciliation.
Phase 5 adds [Docker inventory, Compose registration and registry comparison](docs/docker-inventory.md).
Phase 6 adds [vendor vulnerability feeds, signed offline import, and installed package matching](docs/intelligence.md).
Phase 7 adds [verified offline OCI image scans and CycloneDX evidence](docs/image-assessment.md).
Phase 8 adds [controlled Compose rollout, health verification and rollback](docs/compose-rollout.md).
Phase 9 adds [read-only configuration baselines, drift comparison and remediation verification](docs/configuration-assessment.md).
Phase 10 adds [maintenance schedules and read-only assessment history](docs/scheduling.md).
The [private qualification checklist](docs/qualification.md) covers the review builds and isolated runtime tests.

## Run locally

Build on Linux with the Go version declared in [go.mod](go.mod).

```sh
go build -o /tmp/serverupdateops ./cmd/serverupdateops
/tmp/serverupdateops config init
/tmp/serverupdateops state init
/tmp/serverupdateops state status
/tmp/serverupdateops tui
```

See the [local foundation guide](docs/foundation.md) for storage locations,
schemas, backup and restore, and validation commands. See [inventory and SSH
discovery](docs/inventory-and-ssh.md) for registration and isolated SSH tests.

- [Competitive assessment and technology decision](docs/assessment.md)
- [System architecture and operating model](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Roadmap, acceptance gates, and owner decisions](docs/roadmap.md)
- [Dependency inventory](docs/dependencies.md)
- [Security policy](SECURITY.md) and [contribution guidelines](CONTRIBUTING.md)
