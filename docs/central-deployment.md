# Experimental central deployment

The read-only central lab is implemented. The design below also records
requirements for a future production deployment and centrally dispatched
writes, both subject to owner approval. The standalone browser, CLI and TUI
continue to use local state and direct OpenSSH.

## Initial deployment

Start with one self-hosted Go controller and one explicitly enrolled worker in
a private lab. The controller owns the API, scheduler, authorization policy and
durable job store. The worker calls the controller over authenticated TLS,
claims eligible jobs and uses the shared Go operations and system OpenSSH to
reach its assigned targets. Existing host enrollment and strict known_hosts
checks still apply at the worker. Target machines need no new daemon.

The controller binds to loopback by default. A lab controller with remote
workers needs an explicitly configured address, server certificate, trust
roots and listening policy. All identities use operator-provisioned
certificates and an explicit role mapping. The controller can revoke one
mapping independently of other identities and check it on every request.
The first slice assumes a single active controller and operator-managed backup
storage. No shared external database or external identity service is required.
Select the embedded transactional store and its backup mechanism during the
read-only implementation and verify crash recovery before enabling writes.

## Access and credentials

Authorization applies to each action and inventory scope, including object
reads and audit exports. Scopes start with explicitly assigned host IDs.
Default access is denied. The controller derives the actor from authenticated
transport identity and stored mappings.

| Role | Permitted actions within scope |
| --- | --- |
| Inventory administrator | Register targets, assign roles and workers, revoke mappings. |
| Observer | Read assigned inventory summaries, job status and redacted results. |
| Planner | Request read-only assessments and submit candidate maintenance plans. |
| Approver | Review and approve a submitted, immutable plan digest. |
| Executor | Request dispatch of an approved plan within its authorized window. |
| Worker | Claim assigned typed jobs, renew its lease, and return results for that lease. |
| Auditor | Export authorized redacted audit events. |

For mutations, requester, approver and dispatching executor are distinct
identities. A worker uses a service credential distinct from operator
credentials. Controller enrollment and credential provisioning are explicit
operator operations. Use separate worker identities and OS permissions for
read-only and future write assignments. A read-only worker has no delegated
write capability on its targets. SSH private keys and registry credentials stay
with the worker's approved credential providers. Job payloads carry target
identity, scope and evidence references, while credentials stay outside the job
store and audit exports.

## API contracts and dispatch

Start with versioned endpoints for read-only assessment submission, job status,
worker claims, lease renewal, result submission and scoped audit export.
Accept typed operation requests from the existing closed catalog. The
controller resolves registered host IDs and authorization scope. Client
requests cannot supply a shell command, SSH options, arbitrary destination or
credential path. Bound request and result sizes and enforce operation-specific
deadlines.

A submission has an idempotency key scoped to the authenticated requester and
operation. Write the canonical request digest and stable job ID in the same
transaction. Replays with the same digest return the existing job. A changed
digest for the same key is rejected. Keep this mapping for at least the
documented client retry window. Reject reuse while the key is retained.

A claim transaction records the worker, lease generation, lease deadline
and event before returning work. Renewals and result submissions must match
the current worker and generation. A stale worker cannot overwrite a newer
claim. Record controller-observed timestamps and a monotonic event sequence
for deterministic export. Treat worker timestamps as evidence.

In the initial read-only slice, a lost lease can be retried under a new
generation and a bounded retry policy. A future mutation acquires a
per-target reservation and records dispatch intent before remote execution.
Loss of a lease after dispatch makes the result unknown. Preserve the target
reservation and require read-only reconciliation before release or any later
mutation. A controller-side lease cannot fence a command already running on
a remote host. Central write capability requires proof of host-side exclusion
against other workers and standalone tools for the same targets. Until that
proof, the lab remains read-only.

For write qualification, bind approval to canonical plan digest, operation,
target identity, relevant input evidence, window and expiry. Recheck role
assignment, scope, expiry, blackout and target state at dispatch, then require
the existing operation-specific preflight before mutation. Use the established
canary and verification gates.

## Storage and recovery

Use one transaction for job state, idempotency or lease state when affected,
and the matching audit event. Persist intent before dispatch. Startup checks
the store schema and integrity. Recovery from a failed migration or corrupt
store requires operator intervention. Store an explicit backup generation and
validate backups and schema compatibility before restore.

Restore with dispatch disabled. Revoke worker leases from the restored
generation and reconcile uncertain work against current target evidence.
Rotate or invalidate stale worker session credentials before resuming claims.
A database backup cannot restore the state of an already modified host.
Future write activation requires a rehearsed restore with an interrupted
mutation, stale worker and an independently retained audit export.

Exports contain sequence, actor ID, scope-safe target ID, plan or job ID,
policy decision and bounded outcome. Redact credentials, raw probe output
and network routes unless a separately authorized evidence view requires
them. Test retention and export sequencing, including events older than the
retention cutoff. Configure retention and access to backup and export media
before qualifying a non-lab deployment.

## Implementation and acceptance gates

1. After design approval, build a private read-only lab controller and
   worker. Test certificate revocation, cross-scope request and result
   denial, worker restrictions, idempotency conflicts and bounded input.
2. Exercise duplicate claims, stale lease responses, process termination,
   interrupted reads, deterministic redacted export, storage corruption
   and backup restoration with synthetic endpoints. Run the existing
   standalone test suite against the shared core.
3. Demonstrate read-only operation on operator-selected test hosts. Review
   retention, identity enrollment and backup ownership before broader use.
4. Review central write design separately. Require verified host-side
   exclusion, role separation, approval expiry and reconciliation after lost
   replies before qualifying central APT or Compose mutations.

The owner review covers the single-controller deployment, operator-managed
certificate model, read-only first slice and separate central-write gate.

## First lab implementation slice

The owner approved proceeding with the read-only lab design. The first slice
provides a loopback mutual-TLS listener, scoped assessment submission and job
status reads. The controller uses the existing local inventory and private
atomic store. An explicitly invoked worker can now claim and process one
read-only assessment.

```sh
serverupdateops central serve --cert server.pem --key server.key \
  --client-ca lab-clients.pem --identities identities.json
```

Supply an operator-managed CA and server certificate appropriate for the
loopback address. The default is `127.0.0.1:8443`. The identity file uses schema
version 1. Pin the lowercase SHA-256 fingerprint of each leaf client
certificate. Replace the policy and restart the lab listener to change scopes.

```json
{
  "schema_version": 1,
  "identities": [
    {
      "id": "lab-planner",
      "role": "planner",
      "certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "hosts": ["fixture"]
    }
  ]
}
```

`POST /v1/assessments` takes `{"host_id":"fixture","profile":"linux-baseline@1"}`
and requires a planner certificate and an `Idempotency-Key` label. Identical
submissions return the same job across restarts. Reusing a key with a different
authorized request yields a conflict. `GET /v1/jobs/{id}` supports planners and
observers within their explicit host scope. Responses include the stable ID,
queue sequence, typed assessment request, and job state. The lab store holds up to 2,048 requests, including replay metadata.

### Run one lab worker

Provision a separate client certificate and add a scoped identity with role
`worker` to the controller policy. Restart the controller to load the mapping.
Run the worker with its own local inventory and SSH credentials.

```sh
serverupdateops central work --cert worker.pem --key worker.key \
  --server-ca lab-server-ca.pem
```

The worker verifies the controller's certificate and uses a numeric loopback
HTTPS origin. It checks the registered host ID and the exact SSH route
fingerprint before starting OpenSSH. Previously queued requests without a
route fingerprint require a fresh submission with a new idempotency key.
Drifted routes also require a fresh submission.

A claim holds a 90-second lease. The worker budgets at most 30 seconds for
the read-only probe. A later eligible claim can recover an expired lease,
using a new generation, for up to three attempts. Results must match the
worker identity, host scope and generation. Completed results contain
counts only, with raw probe output and SSH routing excluded. Repeating an
accepted result is idempotent. Late results from an expired or replaced
lease cannot overwrite the current result.

The one-shot worker finishes within its initial lease. A worker client may
renew an active claim with `POST /v1/worker/jobs/{id}/renew` and a JSON body
containing `generation` and `lease_token`. The same scoped worker can
extend a live lease at most twice. Each accepted renewal returns its new
deadline and writes an audit event. Expired, replaced and completed leases
cannot be renewed.

Job records and idempotency keys are pruned on admission of a new request
after a terminal job has been finished for 30 days and no retained audit
event references it. Pending and running requests stay available. Old
terminal records without a finish time receive a full retention interval on
their first subsequent submission transaction. After pruning, a reused
idempotency key creates a new job ID with a higher sequence. Export audit
records independently before local retention expires.

### Export scoped audit events

An identity with role `auditor` can call `GET /v1/audit` using its client
certificate. Results include authorized host labels, job IDs, actor labels,
timestamps, lease generation and event type. The export excludes routes, raw
check evidence and credentials.

A page contains up to 100 events in durable sequence order. Pass its
`next_after` value as `?after=NUMBER` when `has_more` is true. Sequence
gaps can reflect scope filtering or retention. Submissions, claims and
accepted results are stored with their corresponding transitions. Existing
requests created before audit support have no synthesized history.

The controller exposes events from the last 30 days and keeps at most
2,048 events. An expired event is pruned on the next audit-producing write.
The event cap applies independently of the request store cap. An audit
export is a scoped view of controller records, with integrity depending on
the controller's trusted local storage.

### Back up and restore the controller journal

```sh
serverupdateops central backup /absolute/private/backup-directory lab-copy
serverupdateops central restore /absolute/private/backup-directory lab-copy
```

Backup creates a named snapshot from a consistent journal read. The backup
directory and files use the private local store. Existing backup names are
preserved. The artifact contains a capture timestamp, the canonical journal
and its SHA-256 digest. This digest detects accidental corruption. Protect the
backup and its transport using operator-managed storage and access controls.

Restore verifies the digest and validates the embedded journal before
creating state. Use a stopped controller and a new local state directory.
Restore refuses to replace a central journal, including a corrupt journal.
The lab listener and restore share an exclusive controller lock.

Queued requests retain their identity and can be claimed after startup.
Requests running at the snapshot are recorded as interrupted, with recovery
events in the audit journal. Review and submit interrupted work under a fresh
idempotency key. Restore clears previous lease tokens; every new claim
receives a new random token even if its generation number appears in a
discarded history. Upgrade the worker and controller together for the
token-bearing result contract. Start a fresh audit export cursor for the
restored history and retain prior exports separately.

The snapshot covers the central request and audit journal. Provision the
inventory, role mapping, TLS certificates, and worker credentials separately.
The restore operation has no automatic startup or worker dispatch.

### Try the lab workflow

Use a disposable Linux test host and a fresh local XDG state directory.
Register the host with the intended SSH destination and known_hosts entry,
then check the route with the standalone assessment.

```sh
serverupdateops inventory add lab-host TEST_HOST
serverupdateops config assess --profile linux-baseline@1 lab-host
```

Provision distinct planner and worker client certificates. Scope both role
mappings to `lab-host`. The server certificate must cover the loopback IP
that the client uses. Keep the controller running in one terminal with
`central serve`. From another terminal, submit and execute one assessment.

```sh
job_id=$(
  curl --fail-with-body --silent --show-error \
    --cacert server-ca.pem --cert planner.pem --key planner.key \
    -H 'Idempotency-Key: lab-assessment-1' -H 'Content-Type: application/json' \
    --data '{"host_id":"lab-host","profile":"linux-baseline@1"}' \
    https://127.0.0.1:8443/v1/assessments | jq -er '.id'
)
serverupdateops central work --cert worker.pem --key worker.key --server-ca server-ca.pem
curl --fail-with-body --silent --show-error \
  --cacert server-ca.pem --cert planner.pem --key planner.key \
  "https://127.0.0.1:8443/v1/jobs/$job_id"
```

Expect the job to transition from `queued` to `completed`. The final JSON
contains the number of passed, failed and inconclusive checks. Use a new
idempotency key to request a separate assessment. The CI OpenSSH fixture
also exercises this workflow using synthetic client certificates, an
isolated SSH bastion and a forced command that provides fixture values.

## Qualification status

The isolated tests exercise mTLS scope enforcement, request replay, bounded
lease renewal, expiry, replacement-worker recovery, scoped audit export and
journal backup/restore. The OpenSSH fixture drives the full controller-to-worker
workflow through a synthetic bastion. An isolated prefix smoke test builds
both Go binaries twice, compares the outputs within the same toolchain,
exercises local state setup and legacy configuration migration, and removes
the binaries while preserving state.

This acceptance scope is the loopback read-only lab. Practical review on an
operator-selected test host, broader release/platform qualification, and
approval of any official release remain owner gates. Central write capability
requires separate design review and host-side exclusion qualification.
