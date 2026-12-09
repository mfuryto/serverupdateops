# Maintenance schedule evaluation

Phase 10 starts with a local, read-only check of a versioned JSON policy.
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
instant. Job dispatch, overlap control, event history, report retention and TUI
integration are later phase 10 work.
