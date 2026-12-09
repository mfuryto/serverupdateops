# Local browser dashboard

Run the dashboard on the Linux workstation that has OpenSSH access to the
servers. Open the printed loopback URL in a browser on the same workstation
and enter the access code printed in the terminal. Stop the dashboard with
Ctrl+C.

```sh
serverupdateops web
```

The dashboard reads the existing inventory. Register SSH aliases explicitly
with [the inventory CLI](inventory-and-ssh.md). Select a host and run an
assessment to read installed Debian or Ubuntu package versions and the
three active Linux kernel settings in the
[configuration profile](configuration-assessment.md).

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

The dashboard binds to `127.0.0.1` on a system-selected port. It requires
an unprivileged local account and a random 256-bit access code for every
inventory or assessment request. The browser holds the code in page memory
and sends it as a bearer credential. URLs, cookies and browser storage
carry no access code. HTTP responses use `Cache-Control: no-store`.
Keep the terminal access code private.

The HTTP listener accepts only its literal loopback host and port.
Assessment requests require the matching browser origin, a valid code and
a bounded JSON body containing a registered host ID. The browser interface
uses bundled assets with a restrictive content security policy and does
not permit framing or cross-origin reads. It starts one assessment at a
time and uses the existing bounded read-only SSH probes with strict
host-key checking, noninteractive authentication and no agent forwarding.

The browser cannot enroll destinations, supply SSH commands, change
configuration, refresh feeds, approve plans or run a rollout. OpenSSH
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
