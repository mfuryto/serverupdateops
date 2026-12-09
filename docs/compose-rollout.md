# Controlled Compose rollout planning

The first phase 8 slice creates and approves a read-only plan for one service
in a registered Compose project. Register the ordered Compose file set first.
Supply the exact platform manifest digest for the candidate image.

```sh
serverupdateops compose plan create HOST PROJECT CONTAINER REGISTRY/REPOSITORY@sha256:DIGEST
serverupdateops compose plan show PLAN_SHA256
serverupdateops compose plan approve PLAN_SHA256
```

The planner uses the configured SSH route and checks registered file hashes,
container membership and runtime health. It requires a single healthy running
container, an explicit platform manifest for the candidate, and an unambiguous
previous platform manifest from the same registry repository. Mutable tags,
image indexes, unchanged images and ambiguous replicas cannot form a plan.
For private registries, reuse the existing registry credential configuration
and pass `--token-origin` where a separate HTTPS token issuer is required.

The stored read-only plan binds the route, registration, exact service and
container ID, prior and candidate image references, platform, and both config
digests. A SHA-256 identifies the canonical plan. Approval refreshes the
evidence, checks for drift and records the approving local UID. Plans expire
30 minutes after creation and use the private local state store.

Planning and approval make read-only SSH and registry calls. Executing an
approved plan, verifying the replacement service, and restoring an earlier
image configuration are later phase 8 work. An earlier image digest identifies
the prior image independently of any application data or schema recovery.
