#!/bin/sh
set -eu
umask 077

if [ "$#" -ne 3 ]; then
  printf 'Usage: %s REVISION VERSION OUTPUT_DIRECTORY\n' "$0" >&2
  exit 2
fi

export LC_ALL=C GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS='' GOEXPERIMENT=''
export GOOS=linux GOAMD64=v1 GOARM64=v8.0 GOARM=6 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off
repository=$(git rev-parse --show-toplevel)
revision=$(git rev-parse --verify --end-of-options "$1^{commit}")
version=$2
printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'
output=$(cd -- "$3" && pwd -P)
work=$(mktemp -d "$output/.release.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM
export GOMODCACHE="$work/module-cache"

git clone --quiet --shared --no-checkout --no-tags "$repository" "$work/source"
git -c core.hooksPath=/dev/null -C "$work/source" checkout --quiet --detach "$revision"
git -C "$repository" archive --format=tar --output="$work/source.tar" "$revision"
gzip -n -c "$work/source.tar" > "$work/source.tar.gz"

(
  cd "$work/source"
  toolchain=$(go env GOVERSION)
  required=$(awk '$1 == "go" { print "go" $2; exit }' go.mod)
  if [ "$toolchain" != "$required" ]; then
    printf 'Release requires %s, found %s.\n' "$required" "$toolchain" >&2
    exit 1
  fi
  go_root=$(go env GOROOT)
  go build -mod=readonly -trimpath -o "$work/sbom" ./tests/qualification-sbom.go
  for arch in amd64 arm64 arm; do
    mkdir "$work/$arch"
    GOARCH="$arch" go build -mod=readonly -trimpath -buildvcs=true \
      -ldflags "-X github.com/mfuryto/serverupdateops/internal/webui.releaseVersion=$version" -o "$work/$arch/" \
      ./cmd/serverupdateops ./cmd/serverupdateops-apt-helper
    for binary in "$work/$arch/"*; do
      build_info=$(go version -m "$binary")
      printf '%s\n' "$build_info" | grep -Fq "vcs.revision=$revision"
      printf '%s\n' "$build_info" | grep -Fq 'vcs.modified=false'
    done
  done

  for arch in amd64 arm64 arm; do
    target=$arch
    if [ "$arch" = arm ]; then target=armv6; fi
    name="serverupdateops-$version-linux-$target.tar.gz"
    bundle="$work/bundle-$arch"
    mkdir -p "$bundle/serverupdateops-agents"
    cp -- "$work/$arch/serverupdateops" "$work/$arch/serverupdateops-apt-helper" "$bundle/"
    cp -- scripts/serverupdateops-update "$bundle/"
    for companion in amd64 arm64 arm; do
      if [ "$companion" = "$arch" ]; then continue; fi
      cp -- "$work/$companion/serverupdateops" "$bundle/serverupdateops-agents/serverupdateops-linux-$companion"
    done
    cp -- "$go_root/LICENSE" "$bundle/GO-LICENSE"
    cp -- "$go_root/PATENTS" "$bundle/GO-PATENTS"
    cp -- LICENSE "$work/source.tar.gz" "$bundle/"
    cp -- docs/install.md "$bundle/INSTALL.md"

    "$work/sbom" "$bundle/serverupdateops" "$bundle/serverupdateops-apt-helper" > "$work/sbom-native.json"
    "$work/sbom" "$bundle/serverupdateops-agents/"* > "$work/sbom-agents.json"
    jq -s '.[0] as $native | .[1] as $agents | $native | .components += $agents.components' \
      "$work/sbom-native.json" "$work/sbom-agents.json" > "$bundle/serverupdateops.cdx.json"
    printf 'version=%s\nsource_commit=%s\ntarget=linux/%s\ngo_toolchain=%s\n' \
      "$version" "$revision" "$target" "$toolchain" > "$bundle/BUILD-INFO"
    (
      cd "$bundle"
      chmod 0755 serverupdateops serverupdateops-update serverupdateops-apt-helper serverupdateops-agents serverupdateops-agents/*
      chmod 0644 BUILD-INFO GO-LICENSE GO-PATENTS INSTALL.md LICENSE serverupdateops.cdx.json source.tar.gz
      sha256sum BUILD-INFO GO-LICENSE GO-PATENTS INSTALL.md LICENSE serverupdateops serverupdateops-update \
        serverupdateops-apt-helper serverupdateops-agents/* serverupdateops.cdx.json source.tar.gz > SHA256SUMS
      chmod 0644 SHA256SUMS
      tar --format=ustar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
        -cf "$work/bundle.tar" -- BUILD-INFO GO-LICENSE GO-PATENTS INSTALL.md LICENSE SHA256SUMS \
        serverupdateops serverupdateops-update serverupdateops-apt-helper serverupdateops-agents serverupdateops.cdx.json source.tar.gz
    )
    gzip -n -c "$work/bundle.tar" > "$work/$name"
    ln -T -- "$work/$name" "$output/$name"
    printf '%s\n' "$output/$name"
  done
)
