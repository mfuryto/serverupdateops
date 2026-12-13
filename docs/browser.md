# Local browser dashboard

Use the dashboard for SSH inventory and assessment. Enroll the
[host agent](host-agent.md) to apply reviewed APT, Docker and Compose updates
from the browser. Open **Help** beside **Sign out** for the built-in manual.

Run the dashboard on the Linux workstation that has OpenSSH access to the
servers. Open `http://127.0.0.1:8765/` in a browser on the same workstation
and enter the access code printed in the terminal. Stop a foreground
dashboard with Ctrl+C.

```sh
serverupdateops web
```

If port 8765 is in use, choose a different loopback port with
`serverupdateops web --port PORT`.

## Run at login

On a workstation with a running systemd user session, install the program
as `~/.local/bin/serverupdateops` and run:

```sh
~/.local/bin/serverupdateops web install-service
~/.local/bin/serverupdateops web code
```

Open `http://127.0.0.1:8765/`. A systemd user unit starts the dashboard on
login under your account and keeps its access code in a private runtime
file. Use `web code` to retrieve it. Restarting rotates the access code.
After replacing the binary, restart the service with
`systemctl --user restart serverupdateops-web.service`. To stop it and
disable startup, run `systemctl --user disable --now serverupdateops-web.service`.

**Client updates** below the build number checks the latest stable GitHub
release. Approve the displayed version to verify its signed checksum
manifest and install the matching client and agent files. This requires
`gpg` and `gpgv` on the workstation. Installation restarts the user
service and restores the previous client files if it cannot verify the
new dashboard process. Reopen **Client updates** for the result.

The user service uses the systemd user manager's environment. If your
OpenSSH agent is available only in the terminal, run
`systemctl --user import-environment SSH_AUTH_SOCK` from the session where
the agent works, then restart the service.

## Update the workstation client

Use **Client updates** in the sidebar of the installed dashboard service.
Select **Signed release**, **main** or **staging**, then check for updates and
confirm the available version or commit. The updater restarts the dashboard
under your account. See [client installation and updates](install.md#update-the-workstation-client).

To update the enrolled host agents in the same operation, review the server
list and enable **Update enrolled host agents after the client restarts**
before approving the client update. The new client checks and updates the
reviewed agents sequentially after a verified restart. It compares each
agent with the packaged build for its architecture and verifies the agent
after replacement. SSH and sudo access still apply. The operation can use
passwords saved to the workstation's desktop keyring and may install
`jq` if the agent requires it. Reopen **Client updates** for per-server
results. An offline server or failed update does not stop the remaining
checks. A service restart during the agent operation leaves the recorded
progress available and requires checking the unfinished servers before retrying.
To update agents using the installed client, choose **Review host agent updates**
and approve the displayed server list. This action runs independently of the
client update channel selected in the dialog.

## Register and assess a server

In **Inventory**, select **Add server**. For example:

| Field | Example | Purpose |
| --- | --- | --- |
| Host ID | `web-01` | A name you choose for the local inventory. |
| SSH address | `192.0.2.10` or `web-ssh` | The server address, hostname or an existing OpenSSH alias. |
| SSH username | `operator` | The user on the server. Leave it empty to use the configured OpenSSH user. |
| Bastion | `jump-ssh` | Optional jump server used to reach the target. |
| Environment | `lab` | Optional environment label. |
| Groups | `web, linux` | Optional lists the server belongs to. |
| Tags | `internal, eu` | Optional additional labels. |

Click a server in the left-hand inventory to select it. Use the pencil on the
right side of its row to edit its settings. Changing the Host ID or SSH route
requires a new plan. If you change the Host ID, register any Compose projects
you want to manage under the new ID.

In the edit dialog, choose **Delete server** and type the reviewed Host ID.
This only changes local inventory. Saved approvals and rollout records retain
their original IDs. An ID becomes available after renaming or deleting an
entry. Reuse creates a fresh registration with its own agent enrollment,
Compose project registrations and approval history. Resolve any active or
uncertain rollout before changing a server's identity or route or deleting it.

Open the server editor with the pencil button and choose **Test SSH** to
verify the saved connection. Use **Check server** in **Overview** to read
installed Debian or Ubuntu package versions and the active Linux kernel settings in the
[configuration profile](configuration-assessment.md). Prepare authentication
and enroll each SSH host key through a trusted channel as described in the
[inventory and SSH guide](inventory-and-ssh.md). Use an OpenSSH alias
to configure a nondefault port, key or certificate. Assessments run with the registered SSH account's permissions.
Leave **Verified SSH key for updates** blank to use an eligible Ed25519 host
key authenticated through the configured OpenSSH known-hosts files. The
workspace header stays visible while the inventory and the selected view
scroll independently.

If a server already permits root logins, set **SSH username** to `root`
explicitly. Choose **Test SSH** in the server editor, then use **Packages →
Host agent** to enroll the fixed update command over the verified SSH route.
Use the root account's configured SSH key, certificate, or SSH password.
Direct root enrollment does not require a sudo password or configure a sudo
rule. ServerUpdateOps leaves the SSH server's authentication policy in place.

If **Overview** reports missing or stale vendor data, use **Fetch vendor
data and reassess**. The dashboard detects the release, refreshes that
release's feed on the workstation and reruns the assessment. Kernel settings
that the SSH account cannot read remain unverified.

Open **Check for fix** on an affected OS package with a vendor fix. With an
enrolled agent, **Review and install fix** checks the trusted APT candidate
and lets you approve its exact version. The agent checks the reviewed archive
after refreshing package lists. The dashboard reports package installation
and separately rechecks the advisory against the installed package. Without
an agent, use the APT plan on the same screen. Coverage here is limited to
Debian and Ubuntu packages recorded by dpkg. Container images and software
installed outside the OS package database have separate update paths.

The review shows the vendor's fixed version separately from the server's
current APT candidate. If the advisory version indicates Ubuntu Pro
Expanded Security Maintenance (ESM), the review identifies ESM and links
to Canonical's advisory. Check the advisory for the required ESM service.
Refresh package lists after the administrator enables the relevant source.
Installation still requires a trusted, fresh APT candidate and approval of
the exact package version and archive.

Select a server from the sidebar. The pencil in its row opens the editor
with its SSH test, saved credentials and delete action. **Overview** shows
security findings, evidence freshness and links to package and image
updates. Filter findings by next action. **Open APT fix** opens the exact
package and advisory. **Packages** shows current and candidate versions and
leads to a review of the selected changes. **Containers** groups Compose
services by stack and lists standalone containers separately.

**Host agent** in the server header shows its installed build. **Check agent
status** authenticates the agent and compares the installed executable with
the client build for the server architecture. **Update agent** installs that
build after approval.

**Activity** shows running and unresolved operations, followed by saved
results. After a browser reload, a controller operation in progress is
visible again. **Check outcome** looks up the recorded APT request or
reconciles the selected image rollout. The check never dispatches a new
update. A host that cannot supply adequate evidence remains unresolved.
Use **History** in a server's maintenance view for the full saved evidence.

**Fleet overview** shows the latest local assessment of each current
inventory entry. A dash indicates an unavailable count. The reboot column
reports the host's reboot marker. Container counts come from an explicit
**Check all containers for updates** scan and have their own timestamp.
**Check all servers** reads cached APT data and configuration over the
registered routes. **Scheduled checks** persist the chosen interval on the
client. They run while the dashboard service is up, use noninteractive
system OpenSSH authentication, and yield when maintenance takes priority.
They read evidence without refreshing APT repositories, installing updates,
or contacting image registries.

### Save server passwords in the Linux keyring

Set up [optional password storage on the Linux workstation](install.md#optional-save-server-passwords)
before using the keyring. Open a server's pencil menu and expand
**Server passwords**. Save the SSH username in Inventory
first. Enter the SSH password, sudo password, or both, then choose
**Save in Linux keyring**. For key or certificate authentication, leave the
SSH password blank. A blank field preserves its saved value when you update
the other password. Choose **Forget saved passwords** to remove both.

ServerUpdateOps uses the verified Ed25519 host key in Inventory or an
authenticated key from OpenSSH's `known_hosts` during setup. Saved passwords
are tied to the inventory registration, username, destination, bastion and
verified target key. After changing a connection, save passwords for the new
route. Remove credentials for a retired route before deleting or editing it,
or remove that entry directly in the desktop password manager.

The dashboard uses a saved SSH password for that connection and retrieves
sudo credentials only for actions that accept them. A locked keyring may
ask you to unlock it. Review and explicitly start maintenance in the browser.

### Use passwords temporarily

Open a server's pencil menu, expand **Server passwords**, enter the SSH
or sudo password, and choose **Use until this tab closes**. Temporary
passwords stay in memory and are reused for the saved SSH route until
the tab is closed or reloaded. Choose **Clear temporary passwords** in
the server editor to remove them sooner.

Password login requires OpenSSH password authentication on the destination.
Bastions use their configured keys or certificates. Sudo passwords are
used only for operations that accept them, such as agent installation or
[scoped helper authorization](update-plans.md). Routine enrolled agent
updates use the enrolled RPC rule or an existing direct root route.
Inventory, plans, rollout history, browser storage and logs contain no
server passwords.

Package matching uses the cached official vendor snapshot. Select a server
and open **Packages → Vulnerability data**. The dashboard identifies its
distribution, version and release codename over SSH. **Fetch data and assess**
checks the release again, refreshes its official vendor snapshot and assesses
the same server. Use **View assessment** to open the findings. Unsupported
or incomplete release evidence blocks the fetch. The dashboard labels
missing, stale and partial evidence and
shows when the assessment was observed. Affected matches are ordered by
vendor severity. Unknown results or missing severity are marked for review.
Python inventory reads metadata from local site packages, the SSH account's
user site and standard pipx environments. It lists packages outside the APT
assessment. Application-specific virtual environments and Python advisory
matching are outside this inventory. Ubuntu Pro ESM fixes are marked in
the APT findings list. Use **Check APT fix** for the current candidate and
the existing dependency review.

The count is per affected package/advisory match. The dashboard shows up to
500 rows, including the highest priorities first. Priority does not account
for application exposure or business impact. A version in the advisory
describes a vendor fix, and available APT candidates require a separate
[APT assessment](apt-assessment.md).

## Update packages with the host agent

Select the server and open **Host agent** at the top of **Packages**. Choose
**Install agent** or **Update agent** and review the route before granting
sudo. **Last agent update** shows the most recent receipt or reconciliation
status. See [host agent enrollment](host-agent.md) for target prerequisites,
mixed-architecture setup and re-enrollment.

Under **Packages → Package updates**, choose **Refresh package lists** for a
fresh view or **Check cached package updates** to inspect existing indexes.
Select packages individually or choose **Select all candidates** to select
the complete list. Choose **Update selected packages…** to start the reviewed
selection. When APT requires additional upgrades or new dependencies, the dashboard
selects the required package group and displays the original package names
and exact versions. Choose **Install required package group…** to approve
that group. This also works when starting from a CVE, and a successful CVE
update still triggers a separate advisory check. Update the host agent to use
this review workflow. The progress
display and receipt distinguish simulation, installation, version checks and
service evidence. Phased rollout overrides require separate confirmation.

## Install or update the scoped APT helper

Enroll each Debian or Ubuntu target once using trusted provisioning. Deploy
the [scoped installer, signing key and sudo rule](apt-helper-installation.md)
through your existing configuration management or image build. Subsequent
helper installations and updates can run from the browser.

Select an enrolled server and open **Packages → Package updates → APT helper**. Select the signed bundle, enter the independently verified
Ed25519 SSH host public key, review the route and sequence, and confirm the
full digest. If the installer requires a sudo
password, set it under **Server passwords** when editing the server. The dashboard reads
the installed executable's digest back over the pinned SSH connection before
reporting success. A helper installation does not authorize a package update.

## Check Docker images

In **Containers**, choose **Check for
updates**. Use **Container tools and history → Load inventory only** to list
containers with no registry comparison. For direct SSH without the host agent,
choose **Set up Docker access** if the SSH account lacks system socket access.
The check uses the verified Ed25519 host key from OpenSSH or Inventory. It
offers the group change only for a local account and a root-owned socket
writable by the local Docker group.

Review the destination and account and acknowledge the access change. Supply a sudo password if required by the target. The review
is bound to the exact route and account for five minutes and one attempt. The
target's sudo policy must authorize the fixed command. For an operator named
`maintenance`, use this rule.

```sudoers
maintenance ALL=(root) PASSWD: /usr/sbin/usermod -aG docker -- maintenance
```

The command appends membership in the existing `docker` group. Membership
grants root-equivalent privileges. Only authorize accounts intended to have
that access. The dashboard checks the account again before issuing the command
and verifies group membership and Docker access without sudo in a fresh SSH
session. After a verified grant, the dashboard loads containers over SSH.
If verification is uncertain, load the inventory again to check access.

Individual container checks use the tracked image. For numeric tags the check
looks for newer compatible tags in the same major release with the same prefix
and precision (for example, `v1.2.3` to `v1.3.0`). It checks the current tag's
platform digest when it finds no newer candidate or when the tag is floating.
Open the advanced controls to compare another reference or set a trusted
registry token issuer. The result reports any limits on the tag search.
**Check for updates** checks Docker and Compose containers on the selected
host. Standalone containers appear under **Docker**, and Compose services
appear under **Compose**. Use **Updates available** to limit the
table to confirmed candidates. Select **Review update** to review the exact
digest and approve a replacement. A failed or incomplete check is shown next
to the affected container. Images known
only by a local ID have no tracked registry reference. For a reference with
both a tag and digest, the check looks for updates to that tag and uses the
running platform manifest as the baseline where Docker provides it.
Docker Hub uses its official token issuer automatically. With an enrolled
agent, the candidate's tag, platform and exact digest appear before you
approve the update. The receipt shows the resulting image and health.

In **Containers**, choose a stack and select the services to update
individually or use **Select all updatable**. **Update stack…** shows
the order and exact digests. Later services wait for verification of the
preceding one. A failure stops the remaining selection. The result shows an
outcome for each service.

Direct SSH Docker inventory requires access to the target system socket at
`/var/run/docker.sock`. The host agent uses its enrolled operations to reach
the engine. Docker socket access is administrative. Use a
dedicated account or host where that access is appropriate. Registry credentials
come from the controller's configured credential provider. Enter a separate
HTTPS token issuer only if you trust that origin. The check does not pull
layers or replace containers. When the current manifest and a different
candidate can both be verified for a registered Compose project, **Plan
Compose update** carries the exact candidate digest into the existing
approved Compose workflow.

### Replace a standalone Docker container

For an eligible standalone container, take the candidate to **Plan Docker
update**. The reviewed plan records the verified Ed25519 server key.
Review the current container, network and candidate platform digest, approve
the reviewed plan, then separately confirm **Replace container**. The plan expires after
30 minutes. Planning rechecks the tag. Deployment uses the approved digest.

This workflow supports running containers on the default bridge or
local user-defined Docker bridge networks, with no changes in their writable
layers. Docker Engine API 1.44 or later is required for multiple attachments.
Published ports must be explicit. The replacement preserves network IDs, DNS
aliases and configured gateway priorities. Docker allocates a fresh dynamic
address. The replacement must also preserve the inspected configuration and
exact bind or volume identities. Compose, Swarm, non-bridge drivers, static IP
settings, privileged settings, devices, temporary mounts and the `always`
restart policy are outside this scope. The target needs `jq`, `curl` and an SSH account with existing Docker
socket access. Private image pulls use that account's Docker credentials.

The replacement is created and checked before the original is stopped.
The old container is retained under the name shown in rollout status.
If the replacement fails runtime verification during a reachable transaction,
ServerUpdateOps attempts to restore the original. After an interrupted
operation, **Check rollout status** checks the active container read-only.
Verification requires the approved image and configuration, a running
replacement and a retained original. Docker health checks must pass when
configured. Without a check, the report confirms only the observed runtime
and image, with no application health result. If the outcome
remains unresolved, investigate the active and retained containers before
trying another change. Shared volume data follows the application's own
migration and backup procedures.

## Plan and execute CLI-style rollouts in the browser

Under **Packages → Package updates → Available updates**, select a server and
choose **Check cached package updates**. This lists newer versions from that server's local APT indexes,
including packages without a matching advisory. **Plan update** opens the plan
form in **Plans**. Use **Rollouts** to review and start the ordered rollout or
check rollout history. The list reads existing indexes without refreshing them.
It shows the SSH host name, index count and latest local index modification
time, when available. If a manual check elsewhere shows a different result,
verify the SSH target and rerun after the same host's APT indexes are refreshed.

For [APT updates](update-plans.md), select a host and a package. An executable
plan needs the independently verified Ed25519 host public key, staged
artifact SHA-256 and service name. These fields bind the existing root-owned
helper and remote policy. After simulation, review and approve the exact plan.
Add the approved plans to the rollout in order, canary first, then review and
confirm the rollout reference. A failed or uncertain result stops followers.
Use **Rollout status** to reconcile an unresolved member and then explicitly
continue a verified rollout.

For [Compose updates](compose-rollout.md), register the project and its
ordered files, choose the running container and supply the exact candidate
platform digest. Review the prior and candidate image, effective model and
service in the plan before approval. Open the rollout history to reconcile
an uncertain deployment or confirm a rollback to the recorded previous
image. Registry credentials remain in the configured credential provider.
An optional separate HTTPS token issuer uses the same explicit trust rule
as the CLI. Confirm it independently before entering it.

Closing the browser tab leaves an accepted action running. Stopping the
dashboard cancels its local operation context. Agent mutations already
dispatched to the target run in transient systemd units and record a durable
receipt. Use **Last agent update** or rollout history to inspect the outcome
before reconciling or retrying. Saved plans can be reopened by full digest.

## Security boundary

The dashboard binds to `127.0.0.1` on port 8765 by default. It requires
an unprivileged local account and a random 256-bit bearer credential for
authenticated requests. Keep the terminal access code private. The browser
holds that code in page memory. HTTP responses use `Cache-Control: no-store`.

With the user service, select **Remember this browser for 30 days** when
entering the access code. The service issues a separate credential that
survives restarts. The trusted browser profile stores it for the dashboard's
loopback origin, and the service stores its hash and expiry in private local
state. **Sign out** revokes the remembered credential. Remembering a new
browser replaces the previous one. Use a trusted, private browser profile.

The HTTP listener accepts only its literal loopback host and port.
POST requests require the matching browser origin, a valid credential and a bounded
JSON body. Reviewed plans and helper installation require confirmation of
the exact reference. Agent updates require the operator to start the
selected action. Registration uses the same local
validation and atomic storage as the CLI and rejects duplicate IDs.
Assessments only accept registered host IDs. The browser interface
uses bundled assets with a restrictive content security policy and does
not permit framing or cross-origin reads. It runs one assessment or
maintenance operation at a time. OpenSSH keeps strict host-key checks,
disabled agent forwarding and noninteractive key or certificate authentication by default.

Planning, approval, dispatch and reconciliation use the same Go application
checks as the CLI. SSH commands are fixed by the Go application. OpenSSH
uses credentials available to the local operating-system account. A
compromised workstation, browser extension, operator account or local
SSH configuration can compromise that boundary. Keep the dashboard on
a trusted workstation and avoid reverse proxies and forwarded ports.

For a smaller blast radius, use a dedicated unprivileged assessment identity,
scope it to the hosts and environment it needs, and avoid broad sudo or
Docker access. Where supported, use short-lived SSH certificates and
server-side restrictions on assessment accounts. Keep write-capable
credentials and helpers separate. The local OS account remains the
administrative trust boundary for both browser codes.
