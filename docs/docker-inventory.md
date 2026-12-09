# Read-only Docker and Compose inventory

Inventory a registered Docker host through its approved direct or bastion SSH
route.

```sh
serverupdateops docker inventory docker-lab
```

The unprivileged remote login must already have access to the host's standard
Docker Unix socket at `/var/run/docker.sock`. Access to that socket carries
daemon privileges. The operation uses only Docker version, container list,
container inspect and local image inspect. The probe selects the socket
explicitly and ignores user Docker contexts and credential configuration.
It requires neither the Compose plugin nor a root login.

Version 1 JSON reports client and Engine versions and architecture, all
observed containers including stopped containers, and local image evidence.
The container image configuration ID links the observed container to its
local image. The configured reference and any locally recorded repository
digests are reported separately. A locally recorded digest is evidence
from Docker and can represent a manifest or an index. The report does
not query a registry, check whether a tag moved, or claim that an approved
digest is deployed.

Compose membership uses the observed project and service labels. It does
not read, render, or validate Compose files. The output includes the
container state, Docker health status when available, and restart policy.
Inspect templates omit container environments, mounts, commands, arbitrary
labels, and health check logs.

The first slice uses the normal SSH deadline and output cap and limits a
snapshot to 40 containers. Container membership changing during collection
fails the snapshot. Missing local image metadata remains visible as
unavailable. The per-container fields are point-in-time observations and
can change after collection. Rootless and nonstandard sockets, registry
and platform-manifest comparison, approved image identities, and independent
Compose project registration remain future Phase 5 work.

Tests cover a synthetic inventory over OpenSSH via a bastion and run the
actual read-only probe against locally generated fixtures on a disposable
GitHub Actions Docker runner. The fixture creates a stopped container
without pulling or running an image.
