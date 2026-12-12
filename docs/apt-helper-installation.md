# Install the APT helper from the browser

For routine browser APT updates, use the [host agent](host-agent.md). This
guide covers the separate scoped APT helper used for reviewed artifact plans.

The browser can install or replace the APT helper on an enrolled target.
Enrollment establishes an independent trust anchor and can be applied in
bulk using your existing trusted root provisioning, image build or
configuration management. The browser uses the enrolled command for all
subsequent installations.

## Enroll targets once

Build both commands from the reviewed source. Build the target executables
for each target architecture (`amd64` or `arm64`). To build on a Linux
workstation with a compatible Go toolchain:

```sh
target_arch=amd64
CGO_ENABLED=0 GOOS=linux GOARCH="$target_arch" go build \
  -trimpath -o ./serverupdateops-apt-helper ./cmd/serverupdateops-apt-helper
CGO_ENABLED=0 GOOS=linux GOARCH="$target_arch" go build \
  -trimpath -o ./serverupdateops-apt-helper-installer ./cmd/serverupdateops-apt-helper-installer
```

Generate an Ed25519 signing key on a trusted signing workstation. A helper
approved by this signing key will run as root, so scope the key to the fleet
you intend to administer. Keep the private key on the signer.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out apt-helper-private.pem
openssl pkey -in apt-helper-private.pem -pubout -out apt-helper-public.pem
```

Deploy these files through the trusted provisioning system as root. Ensure
their parent directories are root-owned and only root can write to them.

| File | Target path | Mode |
| --- | --- | --- |
| Installer binary | `/usr/libexec/serverupdateops-apt-helper-installer` | `0755` |
| Public key PEM | `/etc/serverupdateops/apt-helper-signing.pem` | `0644` |

Use `visudo` or validate the managed sudoers fragment with it. Replace
`maintenance` with the intended SSH operator account.

```sudoers
maintenance ALL=(root) PASSWD: /usr/libexec/serverupdateops-apt-helper-installer ""
```

The no-arguments entry point reads the signed bundle over SSH standard input.
Its permissions are separate from the
[scoped APT transaction rule and root policy](update-plans.md). Provision
those independently before executing package rollouts. The browser can use
an explicitly supplied sudo password for the installer. The password mode
uses the existing one-attempt handshake and bypasses cached sudo timestamps.

## Sign and install a bundle

On the signing workstation, build a native copy of the installer to produce
bundles for either target architecture. Run the signing command under the
unprivileged signing account. Confirm the binary was built for the intended
architecture from the reviewed commit before signing it.

```sh
go build -trimpath -o ./helper-bundle-tool ./cmd/serverupdateops-apt-helper-installer
./helper-bundle-tool bundle apt-helper-private.pem ./serverupdateops-apt-helper amd64 1 \
  > apt-helper-amd64-1.json
```

Use a strictly increasing sequence for each new binary per target
architecture. One signed bundle can be used on every enrolled target that
trusts the key. In **Packages → Package updates → APT helper**, select the target and choose
**Review helper installation**. Upload the signed JSON, review the sequence
and destination, and enter the exact SHA-256.
The browser uses the registered Inventory key or reuses the Ed25519 host
key authenticated by OpenSSH. An explicitly entered key must be verified
independently.

The installer verifies the signature, binary digest, architecture and
sequence against the root-controlled trust and installation state. It shares
the root APT transaction lock and refuses installation while a transaction is
active or unresolved. The executable is replaced atomically. The controller
then verifies the installed digest over the same pinned SSH route. The
installer records the accepted sequence before replacement. If a connection
or installation is interrupted, review the target and resubmit the same
signed bundle to complete that installation. An earlier sequence or a
different digest at the same sequence is rejected.
