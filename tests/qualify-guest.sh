#!/bin/sh
set -eu
umask 077

# The restricted disposable guest receives this fixture over its pinned SSH
# route. The supplied keyring is a freshly created qualification keyring.
fixture=$1
prefix="$fixture/prefix"
export XDG_CONFIG_HOME="$fixture/config" XDG_STATE_HOME="$fixture/state"
mkdir -p "$prefix/bin"
cli="$prefix/bin/serverupdateops"
helper="$prefix/bin/serverupdateops-apt-helper"

cd "$fixture"
gpgv --keyring "$fixture/qualification.gpg" SHA256SUMS.sig SHA256SUMS
sha256sum --check --strict SHA256SUMS
set -- ./serverupdateops-*-linux-amd64.tar.gz
test "$#" -eq 1
test -f "$1"
mkdir current
tar -xzf "$1" -C current
(
  cd current
  sha256sum --check --strict SHA256SUMS
)

# A modified manifest must fail signature verification.
cp SHA256SUMS altered-manifest
printf '%s\n' 'fixture mutation' >> altered-manifest
if gpgv --keyring "$fixture/qualification.gpg" SHA256SUMS.sig altered-manifest >/dev/null 2>&1; then
  printf '%s\n' 'Altered checksums unexpectedly verified.' >&2
  exit 1
fi

install -m 0755 previous/serverupdateops "$cli"
install -m 0755 previous/serverupdateops-apt-helper "$helper"
"$cli" config init
"$cli" state init
"$cli" inventory add qualification example.invalid
"$cli" state backup
sha256sum "$XDG_CONFIG_HOME/serverupdateops/"*.json "$XDG_STATE_HOME/serverupdateops/state.json" > state-before

install -m 0755 current/serverupdateops "$cli"
install -m 0755 current/serverupdateops-apt-helper "$helper"
cmp current/serverupdateops "$cli"
cmp current/serverupdateops-apt-helper "$helper"
"$cli" config show
"$cli" state restore
case "$("$cli" inventory list)" in *qualification*) ;; *) exit 1;; esac
sha256sum --check state-before

case "$("$cli" config assess-local)" in *'"source": "local-proc-sys"'*) ;; *) exit 1;; esac
"$cli" config baseline capture-local guest-before > baseline.json
"$cli" config compare guest-before > comparison.json
case "$(cat comparison.json)" in *'"source":"local-proc-sys"'*) ;; *) exit 1;; esac

"$cli" sbom inspect current/serverupdateops.cdx.json > inspected-sbom.json
case "$(cat inspected-sbom.json)" in *'"name":"serverupdateops"'*'"name":"serverupdateops-apt-helper"'*) ;; *) exit 1;; esac

rm -- "$cli" "$helper"
test ! -e "$cli" && test ! -e "$helper"
sha256sum --check state-before
test -f "$XDG_STATE_HOME/serverupdateops/configuration-baseline-guest-before.json"
printf '%s\n' 'Verified offline installation, upgrade, checksums, SBOM and removal in the disposable guest.'
