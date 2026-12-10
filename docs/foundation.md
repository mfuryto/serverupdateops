# Local foundation

The browser, CLI and terminal view share local application state. The
controller stores its data in versioned JSON files and runs as a regular user.
Local state commands run offline. SSH assessments and agent maintenance use
the network only for their configured routes and data sources. The terminal
view displays validated local status and supports refresh and quit.

## Configuration and state

- Configuration lives under `$XDG_CONFIG_HOME/serverupdateops`, with
  `$HOME/.config/serverupdateops` as the fallback.
- State lives under `$XDG_STATE_HOME/serverupdateops`, with
  `$HOME/.local/state/serverupdateops` as the fallback.
- Unset and relative XDG paths use the corresponding fallback.
- Run `serverupdateops config init` and `serverupdateops state init` separately.
  Both commands preserve existing valid documents and report invalid documents.
- `serverupdateops config show` and `serverupdateops state status` print
  validated JSON. Exit codes are 0 for success, 1 for operational errors and
  2 for invalid command usage. Errors omit raw document contents and paths.

Version 1 `config.json` is `{"schema_version":1,"compact_view":false}`.
Set `compact_view` to true to hide schema details in the interactive view.
When editing configuration, keep mode 0600 and use an atomic replacement while
the application is idle. Configuration is intended for display preferences.
Keep credentials in the credential providers described in the architecture.

Version 0 is a legacy migration format exercised with synthetic fixtures.
`serverupdateops config migrate` converts
`{"schema_version":0,"compact":true}` and saves the original bytes as
`config.backup.json` before replacement. A repeated migration on version 1
preserves the backup. To roll back, copy the saved bytes to a private temporary
file in the configuration directory and rename it over `config.json` with
the application stopped. Version 0 requires migration before normal use.

Version 1 `state.json` records the initialization time in `created_at` as an
RFC 3339 timestamp. Unknown schema versions fail closed. Duplicate keys,
missing fields, unexpected fields and trailing JSON are rejected in supported
schemas.

## Backup and recovery

Run `serverupdateops state backup` to replace `state.backup.json` with the
current validated state. Run `serverupdateops state restore` to replace a
missing, valid, or malformed primary with the validated snapshot. Restore
rejects unsupported versions and unsafe or oversized files. Preserve snapshots
separately if you need protection from disk loss. The application keeps one
snapshot per store.

Files are private regular files (0600) owned by the effective user, with a
single hard link. Store directories are private (0700) and owned by that user.
Symbolic links in store paths and document names are refused. Use trusted XDG
parents and a local Linux filesystem with working flock, rename and fsync.
Each store serializes cooperating processes with its own stable lock file.
Keep the lock file and directory in place while the application is running.

Each replacement writes a private file beside the destination, syncs and closes
it, renames it over the destination, and syncs the directory. If that last sync
fails, the command reports that the replacement is visible with durability
unconfirmed. A process killed before rename can leave a private `.tmp-*`
file. Remove abandoned temporary files with the application stopped.
Transactions cover a single store. Migration publishes its backup before the
configuration replacement, and a retry after interruption is safe.

The store protects the application from unsafe paths and accidental concurrent
updates by cooperating processes. The local account and root remain trusted.
Use the verified local filesystem assumptions above for each store. Backup
and recovery of other data, such as inventory, job receipts and approvals,
require preserving their own state files. The state backup command copies
only the versioned state document.

## Validation

```sh
go vet ./...
go test -race ./...
go test ./internal/app -run '^$' -fuzz '^FuzzDocuments$' -fuzztime 10s -parallel 2
```

Tests use isolated directories and synthetic inputs. CI runs formatting, vet,
build, race tests and parser fuzzing with a read-only repository token.
