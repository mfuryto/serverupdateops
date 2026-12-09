# Update plans and local approval

Create a plan for one explicitly selected package on a registered host.

```sh
serverupdateops plan create --security-only debian-lab openssl:amd64
serverupdateops plan show FULL_SHA256
serverupdateops plan approve FULL_SHA256
```

Copy the full lowercase SHA-256 digest from the creation output. The
optional `--security-only` scope requires a fresh candidate source recognized
as the host's security pocket. The scope checks where the planned version is
advertised. It does not select a different version or bind a specific
downloaded artifact when several repositories advertise identical versions.

The planner consults the read-only assessment and requires a newer cached
candidate for an installed and unheld package in a healthy dpkg state. At least
one candidate source must be trusted by APT and fresh. A reported package
manager lock or a dpkg audit issue blocks planning. A fixed, unprivileged
`apt-get --simulate --no-remove --only-upgrade --no-download` call pins the
exact candidate and must confirm a single upgrade. Dependency changes,
removals, configuration of other packages, and an unsupported simulation
format produce no plan. The simulator is covered by the same SSH deadline
and output limits as assessment.

The plan binds its versioned action, inventory ID and route, package and
architecture, installed and candidate versions, priority, dated source
evidence, optional security scope and a 30-minute expiry. The digest hashes
the compact UTF-8 Go JSON encoding of the version 1 plan in struct field
order. Review commands validate the file against canonical storage and
recompute the digest. Plan files live under the private XDG state store.

Approval requires the exact digest and rechecks the inventory route,
candidate evidence and native simulation. If the route, versions or
provenance have changed, create a new plan. Expired plans and a controller
clock set before plan creation cannot be approved. A successful approval
records the controller's effective UID and timestamps atomically under the
state lock. Concurrent or repeated approval preserves the original record.
The local account and its administrative controls remain the trust boundary.

Plan creation and approval never execute the upgrade. This first Phase 4
slice does not bind a separate remote host fingerprint, archive checksum,
service-health contract, or rollout authorization. A future executor must
verify the host, resolved artifacts and changes again just before mutation,
and enforce its own remote privileges and recovery rules. Simulation and
local approval are evidence for that future gate.
