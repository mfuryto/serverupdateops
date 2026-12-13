# Install ServerUpdateOps on Linux

Download the [release archive](https://github.com/mfuryto/serverupdateops/releases/latest)
for the Linux workstation running the dashboard. Use `linux-amd64` for a
64-bit x86 system, `linux-arm64` for a 64-bit ARM userspace, or `linux-armv6`
for a 32-bit ARMv6 or newer userspace. The archive includes companion agent
binaries for the other architectures. Keep them next to the workstation
binary as shown below.

## Optional: Save server passwords

Install `secret-tool` on the workstation running the dashboard to save SSH
and sudo passwords across sessions. The dashboard also needs a Linux desktop
keyring that provides Secret Service and can be unlocked by the same user.

On Debian or Ubuntu, install and check `secret-tool`:

```sh
sudo apt update
sudo apt install libsecret-tools
command -v secret-tool
```

In the dashboard, open the server editor, expand **Server passwords**, and
choose **Save in Linux keyring**. If ServerUpdateOps reports that the keyring
is unavailable or locked, unlock it from the workstation's desktop session.
SSH keys, certificates, and **Use until this tab closes** are available
without a desktop keyring.

## Verify the release

Download `SHA256SUMS`, `SHA256SUMS.asc` and the public key listed in the
same release. Confirm the OpenPGP key fingerprint through a trusted channel
before using it. Use these commands in the download directory, replacing
the public key and archive names with the files you downloaded.

```sh
gpg --show-keys --fingerprint RELEASE-SIGNING-KEY.asc
```

After confirming the fingerprint, verify and extract the selected archive.

```sh
(
  set -eu
  archive=ARCHIVE.tar.gz
  gpg --dearmor --output ./release-keyring.gpg RELEASE-SIGNING-KEY.asc
  gpgv --keyring ./release-keyring.gpg SHA256SUMS.asc SHA256SUMS
  awk -v name="$archive" '$2 == name { print }' SHA256SUMS > archive.sha256
  test "$(wc -l < archive.sha256)" -eq 1
  sha256sum --check --strict archive.sha256
  mkdir verified
  tar -xzf "$archive" -C verified
  cd verified
  sha256sum --check --strict SHA256SUMS
)
```

Check that `sha256sum` reports `OK` for your downloaded archive before
extracting it. Start in an empty download directory so the extracted files
and their internal manifest have a dedicated location. The archive's
`BUILD-INFO` identifies the source commit and toolchain.

## Install and start the dashboard

Run these steps as your regular workstation user from the `verified` directory.
The temporary directory keeps replacements on the same filesystem as the
installed binaries.

```sh
(
  set -eu
  bin="$HOME/.local/bin"
  install -d "$bin"
  install -d -m 700 "$bin/serverupdateops-agents"
  staged=$(mktemp -d "$bin/.serverupdateops-install.XXXXXX")
  trap 'rm -rf -- "$staged"' EXIT
  for companion in serverupdateops-agents/*; do
    name=${companion##*/}
    install -m 700 "$companion" "$staged/$name"
    mv -fT -- "$staged/$name" "$bin/serverupdateops-agents/$name"
  done
  install -m 700 serverupdateops "$staged/serverupdateops"
  mv -fT -- "$staged/serverupdateops" "$bin/serverupdateops"
  if [ -f serverupdateops-update ]; then
    install -m 700 serverupdateops-update "$staged/serverupdateops-update"
    mv -fT -- "$staged/serverupdateops-update" "$bin/serverupdateops-update"
  fi
  if systemctl --user is-active --quiet serverupdateops-web.service; then
    systemctl --user restart serverupdateops-web.service
  fi
  "$bin/serverupdateops" web install-service
  "$bin/serverupdateops" web code
)
```

Open `http://127.0.0.1:8765/` on that workstation. Register and verify the
target's SSH route. Choose **Host agent → Install agent** for a
new server or **Update agent** for an enrolled one. See the
[browser guide](https://github.com/mfuryto/serverupdateops/blob/main/docs/browser.md) and [agent prerequisites](https://github.com/mfuryto/serverupdateops/blob/main/docs/host-agent.md).

The separately supplied `serverupdateops-apt-helper` is for the scoped
helper workflow described in [APT helper installation](https://github.com/mfuryto/serverupdateops/blob/main/docs/apt-helper-installation.md).

## Update the workstation client

Open **Client updates** in the sidebar and choose a channel. **Signed
release** downloads and verifies the latest signed release. **main**
builds the current commit on the product branch. **staging** builds the
current commit on the review branch. Choose **Check for updates**, then
**Install release** or **Update client**.

The browser updater uses the local systemd user session. Branch updates
require Git, curl and flock. The updater uses the Go version required by
the approved commit and can download the bundled checksum-pinned toolchain
when needed. The client builds matching agents for supported architectures.
The dashboard restarts to activate the installed build. The sidebar displays
the version, branch and commit. A remembered browser session can reconnect
after restart. Retrieve the new access code with `serverupdateops web code`
if the dashboard asks you to sign in.

### Update from a terminal

From a reviewed source checkout, install the updater if your archive did not
include it.

```sh
mkdir -p "$HOME/.local/bin"
install -m 700 scripts/serverupdateops-update "$HOME/.local/bin/serverupdateops-update"
```

Choose the branch to install as the workstation user.

```sh
~/.local/bin/serverupdateops-update main
~/.local/bin/serverupdateops-update staging
```
