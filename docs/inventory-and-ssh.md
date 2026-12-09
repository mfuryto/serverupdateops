# Inventory and SSH discovery

Register a target explicitly and use its stable inventory ID for discovery.

```sh
serverupdateops inventory add --environment lab --groups test,linux --tags synthetic debian-lab debian-test
serverupdateops inventory list
serverupdateops inventory discover debian-lab
```

The destination accepts an OpenSSH alias or unbracketed IPv4 or IPv6 address.
Set login user, port and credentials in the operator's OpenSSH configuration.
Host IDs, environments, group labels and tag labels use lowercase ASCII
letters, digits, hyphens and underscores. IDs are unique. Groups and tags are
comma-separated and reject duplicate entries. The version 1 inventory is
stored in `inventory.json` alongside the configuration and validated under the
same store lock. The private store limit of 64 KiB applies to inventory.

The system OpenSSH client preserves native SSH configuration, known_hosts and
identity selection. Verify and enroll keys out of band before discovery.
The target connection uses strict verification and batch authentication, with
forwarding and connection multiplexing disabled. Treat SSH configuration and
its proxy commands as trusted. Bastion routes need their own explicit OpenSSH
host-key and authentication settings and await fixture coverage.

The probe uses one fixed shell command, checks that the login identity is
unprivileged, and reads OS release, architecture, kernel and uptime. It checks
for APT, dpkg and Docker executables and the reboot-required marker. The Docker
check only reports executable availability. The JSON result includes the
source, collection time and facts. The overall deadline is 20 seconds and
stdout and stderr are each limited to 32 KiB. Known OpenSSH diagnostics map
to coarse failure categories. CLI errors omit raw SSH output and fingerprints.

## Synthetic validation

The Go tests run the system OpenSSH client and a disposable system `sshd` over
IPv4 and IPv6 loopback. A Go test owns the listener for its lifetime. Each
accepted socket feeds an unprivileged `sshd -i` instance using generated keys,
a temporary client configuration and a forced synthetic response. The
fixture relaxes daemon path checks for its private temporary authorized-keys
file under `/tmp`. This setting belongs only to the fixture.

System OpenSSH exercises native host-key and authentication behavior directly.
The loopback fixture needs no Docker socket, VM management, permanent daemon,
or third-party Go SSH implementation. Disposable Debian and Ubuntu VMs remain
appropriate for later operating-system and native probe qualification.

```sh
SERVERUPDATEOPS_TEST_OPENSSH=1 go test -race ./cmd/serverupdateops -run '^TestOpenSSHDiscovery$' -count=1
go test ./internal/discovery -run '^$' -fuzz '^FuzzFacts$' -fuzztime 10s -parallel 2
```

The loopback test needs `ssh`, `sshd`, `ssh-keygen` and both loopback address
families. It covers known, unknown and changed host keys, failed key
authentication and connection refusal. The forced responses represent Debian
and Ubuntu. Qualification of the remote probe on both operating systems,
bastion coverage, inventory import and backup, and discovery in the TUI remain
open in Phase 2.
