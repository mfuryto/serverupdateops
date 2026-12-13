# Qualification and releases

Review and promote the exact Git commit that passes staging CI. Linux
amd64 guest testing covers Debian 12 and Ubuntu 22.04 and 24.04 LTS.
Debian 12 and Ubuntu 24.04 cover the complete offline binary lifecycle.
ARM smoke testing uses emulation of the distributed binaries.

## Evidence collected in CI

| Check | Evidence |
| --- | --- |
| Reproducible candidate | Build the compressed candidate twice from the same Git commit in separate build directories and compare the complete archives byte for byte. |
| Offline binary lifecycle | Run the previously approved standalone binaries in an unprivileged temporary prefix inside the Debian and Ubuntu 24.04 guests. Initialize inventory and state, replace both binaries with the candidate from the archive, load the existing inventory, restore state, and prove removal leaves state intact. |
| Integrity and component inventory | Generate a CycloneDX document from the candidate binaries and embedded Go build information. Sign the fixture manifest, including the compressed candidate digest, with the temporary test key. Verify the signature and the archive digest before extracting the candidate, check its contents, reject an altered manifest, and inspect the SBOM using the installed candidate. |
| Go vulnerability gate | Run a version-pinned govulncheck against the source and the declared Go toolchain. |
| Local, SSH and rollout behavior | Verify active local kernel evidence and baseline comparison in the guest. The SSH suite tests read-only evidence, then applies a signed synthetic APT upgrade with lost-reply reconciliation. The disposable Docker runner separately exercises digest-pinned Compose rollout, failed health and rollback. |
| Central lab | Exercise mutual TLS, scoped job submission, lease replacement, audit export and offline backup/restore. The loopback lab drives read-only job execution through an isolated SSH bastion. |

The guest lifecycle uses the approved reference
`c48070d3e71ab9ef7ea124c16e8838d7c6d588e5` as its upgrade source.
The fixture public key is transferred through the pinned test SSH route.
Artifacts and keys are kept in disposable test fixtures. Central APT and
Compose execution require their own qualification and authorization.

## SSH and VM qualification

The Go tests run the system OpenSSH client and a disposable system `sshd` over
IPv4 and IPv6 loopback. A Go test owns the listener for its lifetime. Each
accepted socket feeds an unprivileged `sshd -i` instance using generated keys,
a temporary client configuration and a forced synthetic response. The
fixture relaxes daemon path checks for its private temporary authorized-keys
file under `/tmp`. This setting belongs only to the fixture.

System OpenSSH exercises native host-key and authentication behavior directly.
The loopback fixture needs no Docker socket, VM management, permanent daemon,
or third-party Go SSH implementation. Disposable Debian and Ubuntu VMs exercise the native operating-system probes.

```sh
SERVERUPDATEOPS_TEST_OPENSSH=1 go test -race ./cmd/serverupdateops -run '^TestOpenSSHDiscovery$' -count=1
go test ./internal/discovery -run '^$' -fuzz '^FuzzFacts$' -fuzztime 10s -parallel 2
```

The loopback test needs `ssh`, `sshd`, `ssh-keygen` and both loopback address
families. It covers known, unknown and changed host keys, failed key
authentication, connection refusal, explicit bastion forwarding and refusal
when either hop lacks a trusted key. It also exercises discovery from the
TUI. The forced responses represent Debian and Ubuntu.

The CI VM matrix uses QEMU and official Debian 12 and Ubuntu 22.04 and 24.04 amd64
cloud images. The harness checks each download against its published
checksum over HTTPS, injects temporary SSH keys using cloud-init, and launches
the guest with restricted networking and a loopback-only forwarded SSH port.
The guest uses an unprivileged probe account and the actual fixed discovery
command. QEMU uses KVM when available and software emulation otherwise.

```sh
tests/probe-vm.sh debian
tests/probe-vm.sh jammy
tests/probe-vm.sh ubuntu
```

Run each fixture with QEMU, OVMF, cloud-image-utils, curl, OpenSSH and Go on the
host. Set `SERVERUPDATEOPS_VM_PORT` to use a different loopback port. The VM
checks qualify discovery on these amd64 guests.

## Candidate archive

On a Linux amd64 build host, use the Go toolchain declared in `go.mod` and
GNU tar and gzip. From the repository, build an archive for the exact reviewed
commit in an existing private output directory:

```sh
tests/build-candidate.sh REVISION OUTPUT_DIRECTORY
```

The script builds only files tracked at the resolved commit, with module
downloads disabled. The archive contains the CLI, the separately deployed
APT helper, a CycloneDX SBOM, the project GPL license, Go distribution
notices, and `source.tar.gz` with the exact source and build scripts.
`BUILD-INFO` records the commit and toolchain. `SHA256SUMS` covers each
member. The builder installs no files and needs no signing or publishing
credentials. CI uses this builder for both offline lifecycle VM tests.
An operator should verify a signature over the archive digest using an
independently trusted key before extraction. The internal checksums verify
the extracted files against the archive manifest.

## Official Linux releases

Build the reviewed commit using the exact Go toolchain in `go.mod`, GNU
tar and gzip, and jq. The builder needs an existing output directory.

```sh
tests/build-release.sh REVISION VERSION OUTPUT_DIRECTORY
```

The builder emits amd64, arm64, and armv6 archives. Each contains a controller
binary, matching APT helper, agent companions for the other two architectures,
an exact source archive, distribution notices, a CycloneDX SBOM and an
internal file checksum manifest. `BUILD-INFO` records the source commit
and toolchain. The builder uses a clean checkout and disables Go downloads.

1. Review the exact staging SHA, its CI results and release notes. Obtain
   release approval before promotion and publication.
2. Rebuild in independent directories and compare archive bytes. Check the
   native and emulated binaries and inspect the checksums, SBOM and source.
3. Fast-forward `main` and verify both remote tips and CI for the release commit.
4. Sign the annotated tag and the external checksum manifest with the release
   key. Publish the archives, manifest, signature, public key and notes.
5. Verify the published tag, fingerprint, manifest signature and downloaded
   bytes from a clean verification directory. Record platform coverage and
   any distinction between physical and emulated tests.

See the [installation guide](install.md) for consumer verification.
