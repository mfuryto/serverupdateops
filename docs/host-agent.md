# Host agent

The standalone dashboard can optionally enroll a Debian or Ubuntu server with
systemd. Select the host in **Updates**, choose **Install agent** and confirm
with the target administrator's sudo credentials.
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

After signing in to the dashboard, choose the update action to start it.

- In **APT packages**, check available updates and select individual packages
  or use **Select all candidates**. **Update selected packages** refreshes
  configured sources, simulates the selected exact versions, applies the
  eligible upgrades and verifies installed versions and dpkg audit. APT may
  install required new dependencies. Removals, changes to held packages and
  upgrades to unselected installed packages are blocked. The receipt shows
  why APT skipped selected packages and reports newly failed systemd units
  when that evidence is available. The dashboard refreshes the candidate
  list and keeps the date and versions from the last verified installation.
  The progress indicator shows elapsed time and the last stage reported by
  the agent. Choose **Update agent** to get stage details from an older host
  agent. The installation receipt confirms the result.
  To include upgrades waiting for phased rollout, select **Include updates
  waiting for phased rollout** and approve the displayed package versions.
  The exception applies to that operation. The receipt records it.
- **Docker containers** and **Compose services** list workloads through the
  agent. Choose **Check for updates** to see the tracked image and candidate
  platform digest. Review and approve that digest for the healthy workload
  before the controller starts the rollout. The receipt shows the resulting
  image and health. Numeric tags stay within the current major
  version. A failed health check can restore the previous image. An image
  rollback cannot reverse a data migration or restore volumes.

Docker and Compose need the same engine, health checks and tools as the
standalone rollout workflow. Compose project files and their parent
directories must be root-owned and protected from group or world writes.
Labels from the selected container identify the project and files. Projects
must use trusted environment and referenced configuration. The dashboard
checks file access before opening the approval and reports which project
file or parent directory failed the agent's ownership and mode checks.
Image lookups
use the controller's configured registry credentials. Private pulls on
the target use the agent's root-owned Docker credential configuration.

Updates run in transient systemd units and leave an agent receipt. Closing
the dashboard does not stop a dispatched unit. **Last agent update** checks
the current or most recent receipt and can reconcile an interrupted Docker
or Compose result with read-only observations. An unresolved dispatch blocks more
agent writes on that host. Inspect the host before retrying an interrupted
transaction. Choose **Update agent** to upgrade an earlier agent using the
same host enrollment and target administrator sudo. The installer checks that
no maintenance operation is running or unresolved before replacing the
executable.

After reusing a Host ID for the same server, select **Re-enroll existing
agent** in **Updates → Host agent**. Confirm the displayed Host ID and
authorize sudo on the target. The dashboard uses the verified SSH route and
replaces the old controller key for the same SSH account. An active or
unresolved agent job blocks re-enrollment. The dashboard verifies the new
key over SSH before showing success.
