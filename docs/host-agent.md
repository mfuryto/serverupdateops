# Host agent

The standalone dashboard can optionally enroll a Debian or Ubuntu server with
systemd. Select the host in **Updates**, choose **Install agent** and confirm
with the maintenance code and the target administrator's sudo credentials.
The dashboard transfers its own running static Linux executable. If you
build the client with Go, set CGO_ENABLED=0. The client and
target must both be amd64 or both arm64. Enrollment requires a verified SSH
host key, Python 3, sudo and systemd. The initial install uses existing
administrator authority. Never grant passwordless sudo for the bootstrap
interpreter.

The bootstrap verifies the executable's checksum before installing it. It
sets up a private, per-host controller key and a sudo rule granting the
selected SSH account only the fixed agent RPC command. The RPC command
requires a recent request authenticated by the enrolled controller. SSH is
the transport. The agent has no listening network port. For routine use,
configure OpenSSH key or certificate authentication on the client.

## Start an update

After enrollment, authorize maintenance once in the open dashboard tab.
An update button is the explicit start action. The authorization is kept in
memory for ten minutes and expires when the page is closed.

- **APT packages** offers **Refresh package lists** and **Update APT
  packages**. Update refreshes the configured sources, simulates the native
  upgrade, confirms the exact candidate set, applies it and checks installed
  versions and dpkg audit. This mode upgrades installed packages without
  adding or removing packages. The result reports newly failed systemd units
  when that evidence is available. It does not reboot or upgrade the OS release.
  The dashboard rereads candidates after each attempt and shows the dates and
  versions from the last verified installation even after a later no-op or
  failed upgrade.
- **Docker images** and **Compose images** list containers through the
  agent. Choose **Update container** or **Update Compose service** on a
  healthy running workload. The controller selects the tracked image,
  resolves the platform digest, records the internal approval and uses the
  existing rollout verification. Numeric tags stay within the current major
  version. A failed health check can restore the previous image. An image
  rollback cannot reverse a data migration or restore volumes.

Docker and Compose need the same engine, health checks and tools as the
standalone rollout workflow. Compose project files and their parent
directories must be root-owned and protected from group or world writes.
Labels from the selected container identify the project and files. Projects
must use trusted environment and referenced configuration. Image lookups
use the controller's configured registry credentials. Private pulls on
the target use the agent's root-owned Docker credential configuration.

Updates run in transient systemd units and leave an agent receipt. Closing
the dashboard does not stop a dispatched unit. **Last agent update** checks
the current or most recent receipt and can reconcile an interrupted Docker
or Compose result with read-only observations. An unresolved dispatch blocks more
agent writes on that host. Inspect the host before retrying an interrupted
transaction. The first protocol version supports fresh enrollment and
idempotent reinstall of the same executable. It does not replace a different
existing agent binary or enrollment.
