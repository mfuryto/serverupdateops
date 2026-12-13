# Inventory and SSH discovery

Register a target explicitly and use its stable inventory ID for discovery.

```sh
serverupdateops inventory add --environment lab --groups test,linux --tags synthetic debian-lab debian-test
serverupdateops inventory add --bastion jump-lab app-lab app-test
serverupdateops inventory import inventory.json
serverupdateops inventory import --apply inventory.json
serverupdateops inventory list
serverupdateops inventory discover debian-lab
```

The destination accepts an OpenSSH alias or unbracketed IPv4 or IPv6 address,
optionally prefixed by `user@`. The same format applies to a bastion. Use
OpenSSH configuration for the port and credentials, and for the login user
when the destination has no explicit username.
Host IDs, environments, group labels and tag labels use lowercase ASCII
letters, digits, hyphens and underscores. IDs are unique. Groups and tags are
comma-separated and reject duplicate entries. The version 1 inventory is
stored in `inventory.json` alongside the configuration and validated under the
same store lock. The private store limit of 64 KiB applies to inventory.

Import accepts the same version 1 JSON document as `inventory list`. Host
entries may be in any order. Pass `-` to read from standard input or name a
regular file. The default preview reports validated additions and unchanged
entries without writing. `--apply` recalculates the result under the store
lock and atomically writes the complete merge. Matching entries are
idempotent. Duplicate input IDs, conflicting stored entries,
unsafe metadata and unsupported versions reject the whole import. The private
inventory document can also contain a sorted list of `retired_ids` maintained
by browser edits and deletions. This list is omitted from `inventory list`
and is outside the import format. A retired ID can be used again. The
controller assigns a fresh registration on reuse. Import derives registration
from the local inventory and ignores registration values in the input.

After initializing configuration and state, run `serverupdateops tui` to
see the registered routes. Use `d ID` for an explicit read-only probe,
`r` to reload the inventory and `q` to exit. Discovery errors leave the
session open. CLI and TUI use the same registry lookup and report schema.

The system OpenSSH client preserves native SSH configuration, known_hosts and
identity selection. Verify and enroll keys out of band before discovery.
The target connection uses strict verification and batch authentication, with
forwarding and connection multiplexing disabled. Treat SSH configuration as trusted. A route
can name one bastion explicitly. ServerUpdateOps uses OpenSSH stdio forwarding
for that hop and applies strict verification and batch authentication to both
connections. The bastion must allow forwarding to the intended target and port.
Each host can select its own port, user, known_hosts and identity in OpenSSH
configuration. Implicit ProxyJump and ProxyCommand settings are disabled for
managed routes. Multi-hop chains are outside the current route format.

For a bastion reachable from the public internet, define aliases on the
workstation that runs ServerUpdateOps. Use your existing OpenSSH
credentials for each alias.

```sshconfig
Host edge-ssh
    HostName bastion.example.net
    User relay
    Port 2222

Host internal-ssh
    HostName 192.0.2.10
    User operator
```

In the browser inventory, enter `internal-ssh` as **SSH address** and
`edge-ssh` as **Bastion (jump server)** under **Optional routing and labels**.
The bastion account must be able to authenticate noninteractively and
forward to the internal SSH port. Choose **Test SSH** in the server editor
to check the saved route.

Browser maintenance can use a raw Ed25519 host key from the same OpenSSH
known-hosts files. Leave the Inventory key field blank to use this behavior.
OpenSSH must authenticate the server on the registered route before
ServerUpdateOps can bind the key to a plan or approval. This works with
hashed host entries, SSH aliases and custom ports. Existing inventory
pins take precedence. For a route relying on host certificates or a custom
`KnownHostsCommand`, an independently verified raw key is required for
operations that pin an exact Ed25519 key. Host keys unknown to OpenSSH must
be verified through an independent channel before enrollment.

The probe uses one fixed shell command, checks that the login identity is
unprivileged, and reads OS identifier, version, codename, architecture,
kernel and uptime. It checks
for APT, dpkg and Docker executables and the reboot-required marker. The Docker
check only reports executable availability. The JSON result includes the
source, collection time and facts. The overall deadline is 20 seconds and
stdout and stderr are each limited to 32 KiB. Known OpenSSH diagnostics map
to coarse failure categories. CLI errors omit raw SSH output and fingerprints.

## Platform coverage

Debian 12 and Ubuntu 22.04 and 24.04 LTS are covered by the amd64 SSH and VM
qualification matrix. The [qualification guide](qualification.md) documents
the test scope and the architecture-specific checks.
