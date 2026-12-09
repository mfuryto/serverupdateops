#!/bin/sh
set -eu

# The qualification prefix and XDG state belong only to this test.
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
export XDG_CONFIG_HOME="$fixture/config" XDG_STATE_HOME="$fixture/state"
mkdir -p "$fixture/prefix/bin" "$fixture/rebuild" "$fixture/unpacked"
cli="$fixture/prefix/bin/serverupdateops"
helper="$fixture/prefix/bin/serverupdateops-apt-helper"

candidate=$(tests/build-candidate.sh HEAD "$fixture")
rebuild=$(tests/build-candidate.sh HEAD "$fixture/rebuild")
cmp "$candidate" "$rebuild"
sha256sum "$candidate"
tar -xzf "$candidate" -C "$fixture/unpacked"
git archive --format=tar --output="$fixture/source.tar" HEAD
gzip -n -c "$fixture/source.tar" > "$fixture/source.tar.gz"
cmp "$fixture/source.tar.gz" "$fixture/unpacked/source.tar.gz"
cmp LICENSE "$fixture/unpacked/LICENSE"
(
  cd "$fixture/unpacked"
  sha256sum --check --strict SHA256SUMS
  git_sha=${candidate##*/serverupdateops-}
  grep -Fx "source_commit=${git_sha%-linux-amd64.tar.gz}" BUILD-INFO
)
install -m 0755 "$fixture/unpacked/serverupdateops" "$cli"
install -m 0755 "$fixture/unpacked/serverupdateops-apt-helper" "$helper"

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
