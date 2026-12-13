#!/usr/bin/env bash
set -euo pipefail
umask 077

case "${1:-}" in
  debian)
    os=debian
    base=https://cloud.debian.org/images/cloud/bookworm/latest
    image=debian-12-genericcloud-amd64.qcow2
    manifest=SHA512SUMS
    checksum=sha512sum
    version=12
    origin=Debian
    label=Debian-Security
    suite=oldstable-security
    codename=bookworm-security
    distribution=bookworm-security
    ;;
  ubuntu)
    os=ubuntu
    base=https://cloud-images.ubuntu.com/releases/noble/release
    image=ubuntu-24.04-server-cloudimg-amd64.img
    manifest=SHA256SUMS
    checksum=sha256sum
    version=24.04
    origin=Ubuntu
    label=Ubuntu
    suite=noble-security
    codename=noble
    distribution=noble-security
    ;;
  jammy)
    os=ubuntu
    base=https://cloud-images.ubuntu.com/releases/jammy/release
    image=ubuntu-22.04-server-cloudimg-amd64.img
    manifest=SHA256SUMS
    checksum=sha256sum
    version=22.04
    origin=Ubuntu
    label=Ubuntu
    suite=jammy-security
    codename=jammy
    distribution=jammy-security
    ;;
  *) printf 'Usage: %s debian|ubuntu|jammy\n' "$0" >&2; exit 2 ;;
esac

fixture=$(mktemp -d)
qemu_pid=
cleanup() {
  if [[ -n "$qemu_pid" ]]; then
    kill "$qemu_pid" 2>/dev/null || true
    wait "$qemu_pid" 2>/dev/null || true
  fi
  rm -r -- "$fixture"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fetch() {
  curl --fail --silent --show-error --location --retry 3 --max-time 300 \
    --proto '=https' --proto-redir '=https' "$base/$1" -o "$fixture/$1"
}
fetch "$manifest"
fetch "$image"
(
  cd "$fixture"
  awk -v image="$image" '$2 == image || $2 == "*" image || $2 == "./" image' "$manifest" > checksum
  test "$(wc -l < checksum)" -eq 1
  "$checksum" --check checksum
)

ssh-keygen -q -t ed25519 -N '' -f "$fixture/client"
ssh-keygen -q -t ed25519 -N '' -f "$fixture/host"
client_public=$(cat "$fixture/client.pub")
host_public=$(cut -d" " -f1,2 "$fixture/host.pub")
# Seed two signed file repositories. This refresh runs inside the disposable
# guest with only fixture sources enabled. The application only reads them.
keyring="$fixture/gnupg"
mkdir -m 700 "$keyring"
gpg --homedir "$keyring" --batch --pinentry-mode loopback --passphrase '' \
  --quick-generate-key 'ServerUpdateOps VM fixture' ed25519 sign 0
gpg --homedir "$keyring" --batch --armor --export > "$fixture/fixture.asc"
fixture_root=/opt/serverupdateops-fixture
sources=/etc/apt/sources.list.d/serverupdateops-fixture.list
: > "$fixture/sources.list"
# Build two versions of an inert package and the scoped Go helper on
# the runner. Only disposable guests install these synthetic artifacts.
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$fixture/apt-helper" ./cmd/serverupdateops-apt-helper
# Build the previously approved standalone source and the current candidate
# for the private guest lifecycle fixture. No release artifact is uploaded.
baseline=c48070d3e71ab9ef7ea124c16e8838d7c6d588e5
qualification="$fixture/qualification"
mkdir -p "$fixture/previous-source" "$qualification/previous"
git archive "$baseline" | tar -xf - -C "$fixture/previous-source"
(
  cd "$fixture/previous-source"
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$qualification/previous/" \
    ./cmd/serverupdateops ./cmd/serverupdateops-apt-helper
)
qualification_archive=
# Debian and Noble cover the full distribution lifecycle. Jammy runs the
# native SSH, signed helper, APT rollout and host agent integration checks.
if [[ "$1" != jammy ]]; then
  qualification_archive="$fixture/qualification.tar.gz"
  candidate=$(tests/build-candidate.sh HEAD "$qualification")
  candidate_name=${candidate##*/}
  cp tests/qualify-guest.sh "$qualification/qualify-guest.sh"
  gpg --homedir "$keyring" --batch --export > "$qualification/qualification.gpg"
  (
    cd "$qualification"
    sha256sum previous/serverupdateops previous/serverupdateops-apt-helper \
      "$candidate_name" > SHA256SUMS
    gpg --homedir "$keyring" --batch --yes --detach-sign --output SHA256SUMS.sig SHA256SUMS
    tar -czf "$qualification_archive" -- previous "$candidate_name" \
      qualification.gpg qualify-guest.sh SHA256SUMS SHA256SUMS.sig
  )
fi
rollout_package=serverupdateops-rollout-fixture
rollout_service=serverupdateops-fixture.service
for revision in 1.0 2.0; do
  root="$fixture/package-$revision"
  mkdir -p "$root/DEBIAN" "$root/lib/systemd/system"
  chmod 0755 "$root" "$root/DEBIAN" "$root/lib" "$root/lib/systemd" "$root/lib/systemd/system"
  cat > "$root/DEBIAN/control" <<DATA
Package: $rollout_package
Version: $revision
Architecture: amd64
Maintainer: Synthetic fixture <fixture@example.invalid>
Description: ServerUpdateOps rollout fixture
DATA
  cat > "$root/DEBIAN/postinst" <<'DATA'
#!/bin/sh
set -e
systemctl daemon-reload
systemctl restart serverupdateops-fixture.service
DATA
  chmod 0755 "$root/DEBIAN/postinst"
  cat > "$root/lib/systemd/system/$rollout_service" <<'DATA'
[Unit]
Description=ServerUpdateOps synthetic service
[Service]
ExecStart=/bin/sleep infinity
NoNewPrivileges=yes
DATA
  chmod 0644 "$root/lib/systemd/system/$rollout_service"
  dpkg-deb --root-owner-group --build "$root" "$fixture/rollout-$revision.deb"
done
artifact=$(sha256sum "$fixture/rollout-2.0.deb" | cut -d' ' -f1)
cat > "$fixture/rollout-policy.json" <<DATA
{"schema_version":1,"allowed":[{"package":"$rollout_package","architecture":"amd64","installed":"1.0","candidate":"2.0","artifact_sha256":"$artifact","service":"$rollout_service"}]}
DATA
fixture_password=$(openssl rand -hex 24)
fixture_password_hash=$(printf '%s\n' "$fixture_password" | openssl passwd -6 -stdin)
printf 'probe ALL=(root) PASSWD: /usr/libexec/serverupdateops-apt-helper "", /usr/libexec/serverupdateops-apt-helper-installer "", /usr/sbin/usermod -aG docker -- probe, /usr/bin/python3\nprobe ALL=(root) NOPASSWD: /usr/libexec/serverupdateops-agent-test-fixture "", /usr/libexec/serverupdateops-agent-test-fixture busy, /usr/libexec/serverupdateops-agent-test-fixture idle\n' > "$fixture/sudoers"
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$fixture/host-agent" ./cmd/serverupdateops
mkdir "$fixture/agent-v1-source"
git archive 71e34bcb923e3cc6e9c215a7afc42da349664925 | tar -xf - -C "$fixture/agent-v1-source"
(
  cd "$fixture/agent-v1-source"
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$fixture/host-agent-v1" ./cmd/serverupdateops
)
cat > "$fixture/docker-version" <<'DATA'
#!/usr/bin/python3
import socket
import sys

if sys.argv[1:] != ["--config", "/proc/self/fd", "--host", "unix:///var/run/docker.sock",
                   "version", "--format", "{{.Server.Version}}"]:
    sys.exit(2)
try:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect("/run/docker.sock")
except PermissionError:
    print("permission denied", file=sys.stderr)
    sys.exit(1)
print("synthetic")
DATA
cat > "$fixture/docker.socket" <<'DATA'
[Socket]
ListenStream=/run/docker.sock
SocketUser=root
SocketGroup=docker
SocketMode=0660
Accept=yes
DATA
cat > "$fixture/docker@.service" <<'DATA'
[Service]
ExecStart=/usr/bin/true
StandardInput=socket
DATA
CGO_ENABLED=0 go build -trimpath -o "$fixture/apt-helper-installer" ./cmd/serverupdateops-apt-helper-installer
openssl genpkey -algorithm ED25519 -out "$fixture/helper-signer.pem"
openssl pkey -in "$fixture/helper-signer.pem" -pubout -out "$fixture/helper-public.pem"
"$fixture/apt-helper-installer" bundle "$fixture/helper-signer.pem" \
  "$qualification/previous/serverupdateops-apt-helper" amd64 1 > "$fixture/helper-first.json"
"$fixture/apt-helper-installer" bundle "$fixture/helper-signer.pem" \
  "$fixture/apt-helper" amd64 2 > "$fixture/helper-update.json"

# Supply the installer's jq dependency from the signed guest-only APT source.
# The Docker runner separately exercises Compose with the real jq.
mkdir -p "$fixture/jq-package/DEBIAN" "$fixture/jq-package/usr/bin"
chmod 0755 "$fixture/jq-package" "$fixture/jq-package/DEBIAN" "$fixture/jq-package/usr" "$fixture/jq-package/usr/bin"
cat > "$fixture/jq-package/DEBIAN/control" <<'DATA'
Package: jq
Version: 99:1.0+fixture
Architecture: amd64
Maintainer: Synthetic fixture <fixture@example.invalid>
Description: Executable stub for the isolated host agent dependency test
DATA
cat > "$fixture/jq-package/usr/bin/jq" <<'DATA'
#!/bin/sh
test "$#" -eq 1 && test "$1" = --version || exit 1
printf '%s\n' jq-fixture
DATA
chmod 0755 "$fixture/jq-package/usr/bin/jq"
dpkg-deb --root-owner-group --build "$fixture/jq-package" "$fixture/jq.deb"

for repo in fresh stale; do
  published=$(date -uR)
  package=dpkg
  if [[ "$repo" == stale ]]; then
    published=$(date -uR -d '10 days ago')
    package=serverupdateops-stale-fixture
  fi
  entry=main/binary-amd64/Packages
  directory="$fixture/$repo/dists/$distribution"
  mkdir -p "$directory/main/binary-amd64"
  cat > "$directory/$entry" <<DATA
Package: $package
Version: 99:1.0+fixture
Architecture: amd64
Maintainer: Fixture <fixture@example.invalid>
Description: Synthetic version for read-only policy tests
Filename: pool/fixture.deb
Size: 1

DATA
  if [[ "$repo" == fresh ]]; then
    cat >> "$directory/$entry" <<DATA
Package: $rollout_package
Version: 2.0
Architecture: amd64
Maintainer: Synthetic fixture <fixture@example.invalid>
Description: ServerUpdateOps rollout fixture
Filename: pool/rollout-2.0.deb
Size: $(wc -c < "$fixture/rollout-2.0.deb")
SHA256: $artifact

DATA
    {
      cat "$fixture/jq-package/DEBIAN/control"
      printf 'Filename: pool/jq.deb\nSize: %s\nSHA256: %s\n\n' \
        "$(wc -c < "$fixture/jq.deb")" "$(sha256sum "$fixture/jq.deb" | cut -d' ' -f1)"
    } >> "$directory/$entry"
  fi
  expiry=$(date -uR -d '6 days')
  cat > "$directory/Release" <<DATA
Origin: $origin
Label: $label
Suite: $suite
Codename: $codename
Date: $published
Valid-Until: $expiry
Architectures: amd64
Components: main
SHA256:
 $(sha256sum "$directory/$entry" | cut -d' ' -f1) $(wc -c < "$directory/$entry") $entry
DATA
  gpg --homedir "$keyring" --batch --yes --digest-algo SHA256 \
    --output "$directory/InRelease" --clearsign "$directory/Release"
  printf 'deb [arch=amd64 signed-by=%s/fixture.asc] file:%s/%s %s main\n' \
    "$fixture_root" "$fixture_root" "$repo" "$distribution" >> "$fixture/sources.list"
done

# After the legacy tests, leave only a signed local repository containing
# the inert, phased fixture upgrade. No public upstream is reachable by the guest.
agent_suite=agent-fixture
agent_repo="$fixture/agent/dists/$agent_suite"
mkdir -p "$agent_repo/main/binary-amd64"
agent_packages=main/binary-amd64/Packages
cp -a "$fixture/package-2.0" "$fixture/selected-package"
printf '%s\n' 'Depends: serverupdateops-agent-dependency' >> "$fixture/selected-package/DEBIAN/control"
mkdir -p "$fixture/dependency-package/DEBIAN"
chmod 0755 "$fixture/dependency-package" "$fixture/dependency-package/DEBIAN"
cat > "$fixture/dependency-package/DEBIAN/control" <<'DATA'
Package: serverupdateops-agent-dependency
Version: 1.0
Architecture: amd64
Maintainer: Synthetic fixture <fixture@example.invalid>
Description: ServerUpdateOps dependency fixture
DATA
for followup_part in followup followup-lib; do
  for followup_version in 1.0 2.0; do
    directory="$fixture/$followup_part-$followup_version"
    mkdir -p "$directory/DEBIAN"
    chmod 0755 "$directory" "$directory/DEBIAN"
    sed -e "s/serverupdateops-agent-dependency/serverupdateops-agent-$followup_part/" \
      -e "s/^Version:.*/Version: $followup_version/" "$fixture/dependency-package/DEBIAN/control" > "$directory/DEBIAN/control"
  done
  dpkg-deb --root-owner-group --build "$fixture/$followup_part-1.0" "$fixture/$followup_part-before.deb"
  mv "$fixture/$followup_part-2.0" "$fixture/$followup_part-package"
done
printf '%s\n' 'Depends: serverupdateops-agent-followup-lib (>= 2.0)' >> "$fixture/followup-package/DEBIAN/control"
: > "$agent_repo/$agent_packages"
for part in selected dependency followup followup-lib; do
  archive="$fixture/$part.deb"
  dpkg-deb --root-owner-group --build "$fixture/$part-package" "$archive"
  {
    cat "$fixture/$part-package/DEBIAN/control"
    if [[ "$part" == selected ]]; then printf '%s\n' 'Phased-Update-Percentage: 0'; fi
    printf 'Filename: pool/%s.deb\nSize: %s\nSHA256: %s\n\n' "$part" "$(wc -c < "$archive")" "$(sha256sum "$archive" | cut -d' ' -f1)"
  } >> "$agent_repo/$agent_packages"
done
sed -e '/^SHA256:$/,$d' -e "s/^Suite:.*/Suite: $agent_suite/" -e "s/^Codename:.*/Codename: $agent_suite/" \
  "$fixture/fresh/dists/$distribution/Release" > "$agent_repo/Release"
agent_packages_sha=$(sha256sum "$agent_repo/$agent_packages" | cut -d' ' -f1)
agent_packages_size=$(wc -c < "$agent_repo/$agent_packages")
printf 'SHA256:\n %s %s %s\n' "$agent_packages_sha" "$agent_packages_size" "$agent_packages" >> "$agent_repo/Release"
gpg --homedir "$keyring" --batch --yes --clearsign --output "$agent_repo/InRelease" "$agent_repo/Release"
cat > "$fixture/agent-setup" <<DATA
#!/bin/sh
set -eu
state=/var/lib/serverupdateops-agent
id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
case "\${1:-}" in
  busy)
    umask 077
    test ! -e "\$state/current.json"
    printf '{"response":{"state":"running"}}\n' > "\$state/\$id.json"
    printf '"%s"\n' "\$id" > "\$state/current.json"
    exit ;;
  idle)
    test "\$(cat "\$state/current.json")" = '"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"'
    rm -- "\$state/current.json" "\$state/\$id.json"
    exit ;;
esac
mv /etc/apt/sources.list.d /etc/apt/serverupdateops-fixture-sources
mkdir /etc/apt/sources.list.d
if [ -e /etc/apt/sources.list ]; then mv /etc/apt/sources.list /etc/apt/serverupdateops-fixture.list; fi
printf '%s\n' 'deb [arch=amd64 signed-by=$fixture_root/fixture.asc] file:$fixture_root/agent $agent_suite main' > /etc/apt/sources.list.d/agent.list
printf '%s\n' 'APT::Machine-ID "0123456789abcdef0123456789abcdef";' > /etc/apt/apt.conf.d/99-serverupdateops-fixture
dpkg -i '$fixture_root/rollout-1.0.deb'
dpkg -i '$fixture_root/followup-before.deb' '$fixture_root/followup-lib-before.deb'
DATA

cat > "$fixture/user-data" <<DATA
#cloud-config
users:
  - name: probe
    shell: /bin/sh
    lock_passwd: false
    passwd: $fixture_password_hash
    ssh_authorized_keys:
      - $client_public
  - name: root
    lock_passwd: true
    ssh_authorized_keys:
      - $client_public
ssh_pwauth: true
disable_root: false
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$fixture/host")
  ed25519_public: $host_public
package_update: false
package_upgrade: false
DATA
seed_file() {
  printf '  - path: %s\n    permissions: "%s"\n    encoding: gzip+b64\n    content: %s\n' "$2" "${3:-0644}" "$(gzip -c "$1" | base64 -w0)"
}
{
  printf 'write_files:\n'
  seed_file "$fixture/fixture.asc" "$fixture_root/fixture.asc"
  seed_file "$fixture/sources.list" "$sources"
  seed_file "$fixture/apt-helper-installer" /usr/libexec/serverupdateops-apt-helper-installer 0755
  seed_file "$fixture/helper-public.pem" /etc/serverupdateops/apt-helper-signing.pem
  seed_file "$fixture/rollout-policy.json" /etc/serverupdateops/apt-rollout.json
  seed_file "$fixture/sudoers" /etc/sudoers.d/serverupdateops-fixture 0440
  seed_file "$fixture/docker-version" /usr/local/bin/docker 0755
  seed_file "$fixture/docker.socket" /etc/systemd/system/serverupdateops-docker.socket
  seed_file "$fixture/docker@.service" /etc/systemd/system/serverupdateops-docker@.service
  seed_file "$fixture/agent-setup" /usr/libexec/serverupdateops-agent-test-fixture 0755
  seed_file "$agent_repo/$agent_packages" "$fixture_root/agent/dists/$agent_suite/$agent_packages"
  seed_file "$agent_repo/InRelease" "$fixture_root/agent/dists/$agent_suite/InRelease"
  seed_file "$fixture/selected.deb" "$fixture_root/agent/pool/selected.deb"
  seed_file "$fixture/dependency.deb" "$fixture_root/agent/pool/dependency.deb"
  seed_file "$fixture/followup.deb" "$fixture_root/agent/pool/followup.deb"
  seed_file "$fixture/followup-before.deb" "$fixture_root/followup-before.deb"
  seed_file "$fixture/followup-lib.deb" "$fixture_root/agent/pool/followup-lib.deb"
  seed_file "$fixture/followup-lib-before.deb" "$fixture_root/followup-lib-before.deb"
  seed_file "$fixture/jq.deb" "$fixture_root/fresh/pool/jq.deb"
  seed_file "$fixture/rollout-1.0.deb" "$fixture_root/rollout-1.0.deb"
  printf 'services: {}\n' > "$fixture/compose.yaml"
  seed_file "$fixture/compose.yaml" "$fixture_root/compose.yaml"
  seed_file "$fixture/compose.yaml" "$fixture_root/compose-writable.yaml"
  seed_file "$fixture/rollout-2.0.deb" "/var/lib/serverupdateops/apt-artifacts/$artifact.deb"
  for repo in fresh stale; do
    for entry in InRelease main/binary-amd64/Packages; do
      seed_file "$fixture/$repo/dists/$distribution/$entry" "$fixture_root/$repo/dists/$distribution/$entry"
    done
  done
  printf 'runcmd:\n  - [dpkg, -i, %s/rollout-1.0.deb]\n' "$fixture_root"
  printf '  - [chmod, "0664", %s/compose-writable.yaml]\n' "$fixture_root"
  printf '  - [groupadd, --force, docker]\n  - [systemctl, daemon-reload]\n  - [systemctl, start, serverupdateops-docker.socket]\n'
  printf '  - >-\n    apt-get -o Dir::Etc::sourcelist=%s -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update && touch /run/serverupdateops-fixture-ready\n' "$sources"
} >> "$fixture/user-data"

printf 'instance-id: serverupdateops-fixture\nlocal-hostname: serverupdateops-fixture\n' > "$fixture/meta-data"
cat > "$fixture/network-config" <<'DATA'
version: 2
ethernets:
  fixture:
    match:
      macaddress: "52:54:00:12:34:56"
    dhcp4: true
DATA
cloud-localds --network-config="$fixture/network-config" "$fixture/seed.img" "$fixture/user-data" "$fixture/meta-data"

port=${SERVERUPDATEOPS_VM_PORT:-22220}
printf 'fixture-vm %s\n' "$host_public" > "$fixture/known_hosts"
cat > "$fixture/ssh_config" <<CONFIG
Host fixture-vm
  HostName 127.0.0.1
  HostKeyAlias fixture-vm
  Port $port
  User probe
  IdentityFile "$fixture/client"
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile "$fixture/known_hosts"
  GlobalKnownHostsFile /dev/null
CONFIG

accel=tcg
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  accel=kvm
fi
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$fixture/vars.fd"
qemu-system-x86_64 -accel "$accel" -m 2048 -smp 2 -nodefaults \
  -display none -monitor none -serial "file:$fixture/serial.log" -no-reboot \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive "if=pflash,format=raw,file=$fixture/vars.fd" \
  -drive "if=virtio,format=qcow2,file=$fixture/$image" \
  -drive "if=virtio,format=raw,readonly=on,file=$fixture/seed.img" \
  -netdev "user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" \
  -device virtio-net-pci,netdev=net,mac=52:54:00:12:34:56 \
  > "$fixture/qemu.log" 2>&1 &
qemu_pid=$!
if ! SERVERUPDATEOPS_VM_CONFIG="$fixture/ssh_config" SERVERUPDATEOPS_VM_OS="$os" \
  SERVERUPDATEOPS_VM_VERSION="$version" SERVERUPDATEOPS_VM_HOST_KEY="$host_public" \
  SERVERUPDATEOPS_VM_QUALIFICATION="$qualification_archive" \
  SERVERUPDATEOPS_VM_AGENT="$fixture/host-agent" SERVERUPDATEOPS_VM_AGENT_PREVIOUS="$fixture/host-agent-v1" \
  SERVERUPDATEOPS_VM_HELPER_FIRST="$fixture/helper-first.json" SERVERUPDATEOPS_VM_HELPER_UPDATE="$fixture/helper-update.json" \
  SERVERUPDATEOPS_VM_SELECTED_SHA256="$(sha256sum "$fixture/selected.deb" | cut -d' ' -f1)" \
  SERVERUPDATEOPS_VM_ARTIFACT="$artifact" SERVERUPDATEOPS_VM_PASSWORD="$fixture_password" go test -timeout 35m ./cmd/serverupdateops -run '^TestCloudVMProbe$' -v -count=1; then
  cat "$fixture/qemu.log" >&2
  if [[ -f "$fixture/serial.log" ]]; then tail -80 "$fixture/serial.log" >&2; fi
  exit 1
fi
