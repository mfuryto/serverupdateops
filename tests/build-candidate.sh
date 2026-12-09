#!/bin/sh
set -eu
umask 077

if [ "$#" -ne 2 ]; then
  printf 'Usage: %s REVISION OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi

repository=$(git rev-parse --show-toplevel)
revision=$(git rev-parse --verify --end-of-options "$1^{commit}")
output=$(cd -- "$2" && pwd -P)
name="serverupdateops-$revision-linux-amd64.tar.gz"
work=$(mktemp -d "$output/.candidate.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM
mkdir "$work/source" "$work/bundle"

git -C "$repository" archive --format=tar --output="$work/source.tar" "$revision"
tar -xf "$work/source.tar" -C "$work/source"
cp -- "$work/source/LICENSE" "$work/bundle/LICENSE"
gzip -n -c "$work/source.tar" > "$work/bundle/source.tar.gz"
(
  cd "$work/source"
  export GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS='' GOEXPERIMENT=''
  export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off
  toolchain=$(go env GOVERSION)
  required=$(awk '$1 == "go" { print "go" $2; exit }' go.mod)
  if [ "$toolchain" != "$required" ]; then
    printf 'Candidate requires %s, found %s.\n' "$required" "$toolchain" >&2
    exit 1
  fi
  go_root=$(go env GOROOT)
  cp -- "$go_root/LICENSE" "$work/bundle/GO-LICENSE"
  cp -- "$go_root/PATENTS" "$work/bundle/GO-PATENTS"
  go build -mod=readonly -trimpath -buildvcs=false -o "$work/bundle/" \
    ./cmd/serverupdateops ./cmd/serverupdateops-apt-helper
  go run -mod=readonly ./tests/qualification-sbom.go "$work/bundle/serverupdateops" \
    "$work/bundle/serverupdateops-apt-helper" > "$work/bundle/serverupdateops.cdx.json"
  printf 'source_commit=%s\ntarget=linux/amd64\ngo_toolchain=%s\n' \
    "$revision" "$toolchain" > "$work/bundle/BUILD-INFO"
)

(
  cd "$work/bundle"
  chmod 0755 serverupdateops serverupdateops-apt-helper
  sha256sum BUILD-INFO GO-LICENSE GO-PATENTS LICENSE serverupdateops \
    serverupdateops-apt-helper serverupdateops.cdx.json source.tar.gz > SHA256SUMS
  chmod 0644 BUILD-INFO GO-LICENSE GO-PATENTS LICENSE serverupdateops.cdx.json source.tar.gz SHA256SUMS
  tar --format=ustar --mtime=@0 --owner=0 --group=0 --numeric-owner \
    -cf "$work/bundle.tar" -- BUILD-INFO GO-LICENSE GO-PATENTS LICENSE SHA256SUMS serverupdateops \
    serverupdateops-apt-helper serverupdateops.cdx.json source.tar.gz
)
gzip -n -c "$work/bundle.tar" > "$work/$name"
ln -T -- "$work/$name" "$output/$name"
printf '%s\n' "$output/$name"
