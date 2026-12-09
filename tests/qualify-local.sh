#!/bin/sh
set -eu

# The qualification prefix and XDG state belong only to this test.
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
export XDG_CONFIG_HOME="$fixture/config" XDG_STATE_HOME="$fixture/state"
export CGO_ENABLED=0
mkdir -p "$fixture/prefix/bin" "$fixture/rebuild"
cli="$fixture/prefix/bin/serverupdateops"
helper="$fixture/prefix/bin/serverupdateops-apt-helper"

go build -trimpath -buildvcs=false -o "$cli" ./cmd/serverupdateops
go build -trimpath -buildvcs=false -o "$helper" ./cmd/serverupdateops-apt-helper
go build -trimpath -buildvcs=false -o "$fixture/rebuild/serverupdateops" ./cmd/serverupdateops
go build -trimpath -buildvcs=false -o "$fixture/rebuild/serverupdateops-apt-helper" ./cmd/serverupdateops-apt-helper
cmp "$cli" "$fixture/rebuild/serverupdateops"
cmp "$helper" "$fixture/rebuild/serverupdateops-apt-helper"

# The local profile needs neither initialized state nor an SSH connection.
case "$("$cli" config assess-local)" in *'"source": "local-proc-sys"'*) ;; *) exit 1;; esac

"$cli" config init
"$cli" state init
"$cli" state backup
"$cli" state restore
"$cli" inventory add fixture example.invalid
case "$("$cli" inventory list)" in *fixture*) ;; *) exit 1;; esac

# Exercise a supported legacy configuration migration on isolated state.
printf '%s\n' '{"schema_version":0,"compact":true}' > "$XDG_CONFIG_HOME/serverupdateops/config.json"
"$cli" config migrate
case "$("$cli" config show)" in *'"compact_view":true'*) ;; *) exit 1;; esac

rm -- "$cli" "$helper"
test -f "$XDG_STATE_HOME/serverupdateops/state.json"
test -f "$XDG_CONFIG_HOME/serverupdateops/config.json"
