# Controlled Compose rollout planning

For selecting and updating multiple services in one stack, see the
[browser host-agent workflow](host-agent.md#start-an-update). This guide
covers the standalone CLI workflow.

Create and approve a plan for one service in a registered Compose project. Register the ordered Compose file set first.
Supply the exact platform manifest digest for the candidate image.

```sh
serverupdateops compose plan create HOST PROJECT CONTAINER REGISTRY/REPOSITORY@sha256:DIGEST
serverupdateops compose plan show PLAN_SHA256
serverupdateops compose plan approve PLAN_SHA256
```

The planner uses the configured SSH route and checks registered file hashes,
container membership and runtime health. It requires a single running
container, a passing Docker health check when configured, an explicit
platform manifest for the candidate, and an unambiguous
previous platform manifest from the same registry repository. Mutable tags,
image indexes, unchanged images and ambiguous replicas cannot form a plan.
For private registries, reuse the existing registry credential configuration
and pass `--token-origin` where a separate HTTPS token issuer is required.

The stored read-only plan binds the route, registration, exact service and
container ID, prior and candidate image references, platform, and both config
digests. A SHA-256 identifies the canonical plan. Approval refreshes the
evidence, checks for drift and records the approving local UID. Plans expire
30 minutes after creation and use the private local state store.

## Deploy and verify

```sh
serverupdateops compose rollout run PLAN_SHA256
serverupdateops compose rollout status PLAN_SHA256
serverupdateops compose rollout reconcile PLAN_SHA256
serverupdateops compose rollout rollback PLAN_SHA256
```

Create a fresh plan with the execution-aware CLI if an older record omits
`model_sha256`. The executable plan fingerprints the rendered Compose model
in addition to the registered file hashes. Only the fingerprint returns to
the controller. The remote account needs Docker Compose v2, jq, flock and
access to the local Docker socket. Any pull uses the remote account's existing
Docker credentials. Controller registry access for planning is separate.

Run revalidates approval, route, registration, current container, effective
Compose model, and the registry evidence. The remote command repeats the file,
effective model, source container, and expiry checks. It builds a private
copy of the effective model and checks its rendering after changing the
selected service's image, pull policy, and registration label. The requested
manifest reference has to resolve to the approved config digest on the remote
daemon before Compose recreates the service. Deployment uses
`up --no-deps --no-build --pull never --wait` scoped to one service.
Verification checks the replacement container ID, image reference, config
digest, membership, running state, and Docker health check.

The controller records dispatch before starting the remote operation. A
controller lock serializes local jobs. A remote account lock serializes
commands for the registered project. An interrupted or inconclusive operation
leaves an unresolved rollout. Use `reconcile` to get an observation without
sending another mutation. A failed health check records the observed
replacement so it can be inspected or explicitly rolled back. Out-of-band
changes require a fresh review of the project and its running containers.

Rollback targets the recorded candidate container and uses the exact
previous image and config digest. It requires an explicit command and records
the operator UID. The same running and health checks apply to the restored
service. Rollback is an image replacement. Application data, volumes,
migrations and schema recovery require their own reviewed procedures.
Review the vendor's downgrade and schema guidance before running it.

This workflow supports a single replica with Docker health checks. Services
with a build, provider, lifecycle hooks, development watch, or unresolved
external configuration and secret inputs are outside the execution scope.
The base Compose files are kept in place. The live container records the
registered project revision and pinned image. Operators using Compose outside
ServerUpdateOps should account for the base file's image setting.
