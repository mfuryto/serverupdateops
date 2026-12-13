# Host agent

The standalone dashboard can optionally enroll a Debian or Ubuntu server with
systemd. Select the host, open **Host agent** at the server header, then
choose **Install agent** and confirm with the target administrator's
credentials.
The dashboard detects the target's Linux CPU and userspace bit width over
SSH. It supports `amd64`, `arm64` and 32-bit ARMv6 or later. A matching client
can supply its own static executable. Official [Linux archives](install.md)
include matching companions for the other supported architectures. For
custom builds, put static
companion binaries built from the same revision in `serverupdateops-agents`
next to the client executable, named `serverupdateops-linux-amd64`,
`serverupdateops-linux-arm64` and `serverupdateops-linux-arm`. Build 32-bit
companions with `GOARM=6` and disable cgo for every architecture. The
controller checks the architecture and build identity before transfer.
Enrollment requires a verified SSH
host key, Python 3, sudo and systemd. The initial install uses existing
administrator authority. Never grant passwordless sudo for the bootstrap
interpreter.

The bootstrap verifies the executable's checksum before installing it and
sets up a private, per-host controller key. For a normal SSH account, it
configures a sudo rule granting only the fixed agent RPC command. If the
server already permits root logins, explicitly set the inventory SSH username
to `root`. Enrollment and updates then use that account over verified SSH
without a sudo rule. Existing enrollments remain tied to their original SSH
account. Root SSH credentials grant administrator access on their own, so use
a scoped regular account where available. The RPC command
requires a recent request authenticated by the enrolled controller. SSH is
the transport. The agent has no listening network port. For routine use,
configure OpenSSH key or certificate authentication on the client.

**Host agent** in the server header displays the status of the installed build.
**Check agent status** compares the executable on the verified SSH route
with the local binary for the target architecture. **Update agent** installs
the build supplied with this controller when you approve it. Installation
and updates also install `jq` if it is missing on a host with APT. The
bootstrap uses the host's configured package sources and keeps existing
configuration files. **Update agent** is available even when the build is
current, so it can install a missing dependency.

## Start an update

After signing in to the dashboard, choose the update action to start it.

- In **APT packages**, check available updates and select individual packages
  or use **Select all candidates** to select the complete available list.
  **Review selected updates** opens the version review. After approval the agent refreshes
  configured sources, simulates the selected exact versions, applies the
  eligible upgrades and verifies installed versions and dpkg audit.
  If APT requires extra upgrades or new dependencies, the dashboard selects
  them for review with the original package names and exact versions.
  **Review and install package group** requires explicit approval. The
  agent repeats the simulation and stops for a new review if the group
  changes. The CVE path keeps its archive check and advisory verification.
  Removals and held package changes remain blocked. The receipt shows
  why APT skipped selected packages and reports newly failed systemd units
  when that evidence is available. The dashboard refreshes the candidate
  list and keeps the date and versions from the last verified installation.
  The progress indicator shows elapsed time and the last stage reported by
  the agent. Choose **Update agent** to get stage details from an older host
  agent. The installation receipt confirms the result.
  To include upgrades waiting for phased rollout, select **Include updates
  waiting for phased rollout** and approve the displayed package versions.
  The exception applies to that operation. The receipt records it.
- **Containers** lists Compose stacks and standalone Docker containers through the
  agent. Choose **Check all containers for updates** to see the tracked image and candidate
  platform digest. For each candidate, the dashboard checks the update
  requirements through the enrolled agent and shows whether it is ready
  for review or blocked. Docker checks include container settings, networks
  and writable-layer changes. Compose checks include the project files,
  current registration and rendered service model. These checks do not pull
  an image or replace a container. Review and approve the digest for the running workload
  before the controller starts the rollout. An existing Docker health check
  must pass. Containers without a Docker health check are eligible. The
  agent observes the approved image running across two samples and the
  receipt reports that no Docker health check is configured. Numeric tags stay within the current major
  version. A failed health check can restore the previous image. An image
  rollback cannot reverse a data migration or restore volumes.
  **Containers** groups services by stack and checks Compose images when first
  opened for the selected server. The manual check also covers standalone
  containers. Select services within a stack individually or with
  **Select all updatable**. If an enrolled project moved,
  **Review project location** verifies its current files and updates the registration. **Review stack update** lists
  the exact images in execution order. The controller verifies the selected
  service plans before dispatching updates. It then updates and verifies one
  service at a time. The stack shows which service is being checked,
  updated or verified. A failed or rolled-back service stops the rest of the
  batch. Verified earlier services keep their new images. Each dispatched
  service has its own rollout history.

Docker and Compose need the same engine, health checks and tools as the
standalone rollout workflow. Compose project files and their parent
directories must be root-owned and protected from group or world writes.
Labels from the selected container identify the project and files. Projects
must use trusted environment and referenced configuration. The dashboard
checks file access before opening the approval and reports which project
file or parent directory failed the agent's ownership and mode checks.
If Docker provides no usable project paths, a previously managed service can
recover its registration only when protected files match its recorded
fingerprint. If the files cannot be verified, recreate the service from the
trusted Compose project directory with the same project name, then check it
again.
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
agent** in **Host agent** in the server header. Confirm the displayed Host ID and
authorize sudo on the target. The dashboard uses the verified SSH route and
replaces the old controller key for the same SSH account. An active or
unresolved agent job blocks re-enrollment. The dashboard verifies the new
key over SSH before showing success.
