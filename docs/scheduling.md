# Maintenance schedule evaluation

The scheduler evaluates a local, versioned JSON policy.
Provide a regular file or pass `-` to read standard input.

```sh
serverupdateops schedule check policy.json
serverupdateops schedule check --at 2026-12-12T22:30:00+01:00 policy.json
```

```json
{
  "schema_version": 1,
  "time_zone": "Europe/Oslo",
  "windows": [
    {"day": "saturday", "start": "22:00", "end": "02:00"}
  ],
  "blackouts": [
    {"start": "2026-12-24T00:00:00+01:00", "end": "2026-12-27T00:00:00+01:00"}
  ],
  "expires_at": "2027-01-01T00:00:00+01:00"
}
```

Window times use the named IANA zone and a lowercase English weekday. An end
time earlier than the start continues into the next local day. Starts are
inclusive and ends exclusive. During daylight-saving transitions, skipped
local times have no matching instants and repeated local times are eligible
in both occurrences. Blackouts and optional expiry use absolute RFC 3339
timestamps with offsets. Expiry takes precedence over blackouts, which take
precedence over weekly windows.

The versioned JSON decision includes UTC and local timestamps, a reason code
and whether the instant is allowed. Exit status is zero when allowed and one
when denied. Invalid input emits a diagnostic. This check evaluates a single
instant and can also evaluate a hypothetical time.

## Run and review a scheduled assessment

```sh
serverupdateops schedule run --profile linux-baseline@1 policy.json HOST_ID
serverupdateops schedule run-local policy.json
serverupdateops schedule history
serverupdateops schedule history --format text
```

Invoke `schedule run` directly or from an operator-managed timer. It evaluates
the current time before admitting one read-only configuration assessment. The
window governs admission. An admitted assessment can finish after the window
closes. The local controller lock prevents overlap between scheduled
assessment invocations sharing the same state directory.

The local variant uses the same schedule and overlap controls, reads the
active profile on this machine, and records its local source in history.

Job history records the host label or local source, profile, timestamps, outcome and check
counts. SSH destinations, raw evidence and transport error details are
excluded from these reports. Sequence numbers preserve admission order. A
later admitted job marks a leftover running record as interrupted before
starting its own assessment. The TUI job history view uses the same records
and text formatter as the CLI.

Local history retains up to 256 records. Finished records older than 30 days
are omitted when viewing history and pruned when another job is admitted.
The schedule runner dispatches configuration assessments. APT and Compose
rollouts use their separate approval flows.
