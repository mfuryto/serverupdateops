# Read-only Docker and Compose inventory

Inventory a registered Docker host through its direct or bastion SSH route.

```sh
serverupdateops docker inventory docker-lab
```

The unprivileged remote login needs existing access to the standard Docker
Unix socket at `/var/run/docker.sock`. Socket access carries daemon privileges.
The probe uses Docker version, container list, container inspect and local
image inspect. It selects the socket explicitly and ignores Docker contexts
and credential configuration on the managed host.

The version 1 inventory reports Engine and client versions, their platform,
containers including stopped containers, and local image evidence. The
container's image configuration ID links it to its local image. A configured
image reference, a locally recorded repository digest, and a container's
state are independent observations. The probe omits environments, mounts,
commands, arbitrary labels and health check logs. Missing local image
metadata is visible as unavailable. An inventory with more than 40
containers, excessive output, or changing membership fails rather than
returning a partial snapshot.

## Register a Compose project

Supply a registered host, the Compose project name, its absolute directory and
ordered absolute Compose file paths. Review the files before registering them.

```sh
serverupdateops compose register docker-lab web /srv/web /srv/web/compose.yaml /srv/web/production.yaml
serverupdateops compose list
serverupdateops compose compare docker-lab web web-app-1 registry.example.com/team/web:stable
```

Registration resolves paths and hashes the explicitly named regular files over
SSH. Canonical files must remain inside the canonical project directory. The
local private configuration stores their ordered paths and SHA-256 hashes. Use
`compose register --replace` after reviewing changes to a registered project.

Compose comparison matches the container's project, service, working
directory and ordered configuration-file labels against the registration.
It checks the file hashes again before any registry request. Containers
without matching directory and file labels, and changed inputs, fail
closed. Compose labels describe observed membership. They do not prove
which file contents were used when the container was created. The probe
neither renders Compose files nor reads their environment, includes,
secrets or resolved configuration. The Compose plugin is optional.

## Compare a platform digest

```sh
serverupdateops docker compare docker-lab web-app-1 registry.example.com/team/web:stable
```

Always supply a fully qualified registry authority, repository and explicit
tag or SHA-256 digest. The controller contacts only that registry and, if
configured or same-origin, its token issuer. Neither an SSH host nor a
container label can choose the registry credential authority. The client
reads OCI or Docker v2 manifests, indexes and config metadata. It selects
an unambiguous Linux platform using the observed local image's OS,
architecture and variant, and verifies content digest and descriptor size.
It downloads no image layers.

The report separates the top-level reference digest, selected platform
manifest digest, image configuration digest, and observed container state.
An observed manifest is reported only when matching, locally recorded
digests from the explicitly selected repository can be resolved to one
platform manifest whose configuration matches the local image ID. Absent,
ambiguous or unavailable historical evidence leaves manifest comparison
unknown. A matching config digest is separate evidence and does not imply
identical manifest bytes. No registry comparison changes a deployed image
or approves a rollout.

## Private registry authentication

Configure the controller account's existing Docker credential helper in
`DOCKER_CONFIG/config.json` or `~/.docker/config.json`. The file must be an
owned, non-group- and non-world-writable regular file. Select a helper with
`credHelpers` for the exact authority, including any port, or use
`credsStore`. ServerUpdateOps calls only the helper's `get` operation, after
an authentication challenge. Use a username and password or a read-only
registry token as the helper's username/password pair. Inline Docker auth
entries and identity refresh tokens are outside the current scope.

The client accepts Basic and Distribution Bearer challenges over verified
HTTPS. Bearer tokens are requested for exactly the repository's `pull`
scope. A separately hosted token issuer needs explicit approval, for example
`docker compare --token-origin https://auth.example.com docker-lab web-app-1 registry.example.com/team/web:stable`.
HTTPS redirects are refused, including redirects to blob storage. Use
registries that serve their small config blobs directly. Helper output,
authorization headers, token responses and registry response bodies are
excluded from errors and reports. HTTP reads, helper outputs and deadlines
are bounded.

Tests exercise the native read-only Docker probe on a disposable CI runner,
synthetic SSH through a bastion, Compose path resolution and file drift,
and isolated HTTPS registry fixtures with synthetic credentials. Rootless
and nonstandard Docker sockets, application-level health, and image
activation remain outside this workflow.
