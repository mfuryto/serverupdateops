# Local browser dashboard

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
file. Use `web code` to retrieve it. Restarting the service rotates the
code. After replacing the binary, restart the service with
`systemctl --user restart serverupdateops-web.service`. To stop it and
disable startup, run `systemctl --user disable --now serverupdateops-web.service`.

The user service uses the systemd user manager's environment. If your
OpenSSH agent is available only in the terminal, run
`systemctl --user import-environment SSH_AUTH_SOCK` from the session where
the agent works, then restart the service.

## Register and assess a server

In **Inventory**, select **Add server**. Give the server a unique host ID
and an OpenSSH alias or IP address. Optional fields include a bastion,
environment, groups and tags. Registration saves the route to the local
inventory. Select **Run assessment** to connect and read installed Debian
or Ubuntu package versions and the active Linux kernel settings in the
[configuration profile](configuration-assessment.md). Prepare authentication
and enroll each SSH host key through a trusted channel as described in the
[inventory and SSH guide](inventory-and-ssh.md).

Package matching uses the cached official vendor snapshot. Prepare it with
`serverupdateops intelligence fetch DISTRIBUTION CODENAME` as a separate
CLI operation. The dashboard labels missing, stale and partial evidence and
shows when the assessment was observed. Affected matches are ordered by
vendor severity. Unknown results or missing severity are marked for review.
The count is per affected package/advisory match. The dashboard shows up to
500 rows, including the highest priorities first. Priority does not account
for application exposure or business impact. A version in the advisory
describes a vendor fix, and available APT candidates require a separate
[APT assessment](apt-assessment.md).

## Security boundary

The dashboard binds to `127.0.0.1` on port 8765 by default. It requires
an unprivileged local account and a random 256-bit access code for every
inventory or assessment request. The browser holds the code in page memory
and sends it as a bearer credential. URLs, cookies and browser storage
carry no access code. HTTP responses use `Cache-Control: no-store`.
Keep the terminal access code private.

The HTTP listener accepts only its literal loopback host and port.
Registration and assessment requests require the matching browser origin,
a valid code and a bounded JSON body. Registration uses the same local
validation and atomic storage as the CLI and rejects duplicate IDs.
Assessments only accept registered host IDs. The browser interface
uses bundled assets with a restrictive content security policy and does
not permit framing or cross-origin reads. It starts one assessment at a
time and uses the existing bounded read-only SSH probes with strict
host-key checking, noninteractive authentication and no agent forwarding.

The browser can register local inventory entries and run read-only
assessments. SSH commands are fixed by the Go application. OpenSSH
uses credentials available to the local operating-system account. A
compromised workstation, browser extension, operator account or local
SSH configuration can compromise that boundary. Keep the dashboard on
a trusted workstation and avoid reverse proxies and forwarded ports.

For a smaller blast radius, use a dedicated unprivileged assessment identity,
scope it to the hosts and environment it needs, and avoid broad sudo or
Docker access. Where supported, use short-lived SSH certificates and
server-side restrictions on assessment accounts. Keep write-capable
credentials and helpers separate. The existing CLI performs approved
[APT](update-plans.md) and [Compose](compose-rollout.md) updates.
