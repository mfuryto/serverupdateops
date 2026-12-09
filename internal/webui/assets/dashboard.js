"use strict";

(() => {
  const byID = (id) => document.getElementById(id);
  const text = (id, value) => { byID(id).textContent = value; };
  const show = (id, visible) => { byID(id).hidden = !visible; };
  const notice = (id, message) => {
    text(id, message);
    show(id, Boolean(message));
  };
  const label = (value) => {
    if (value === "lts") return "LTS";
    const name = value.replaceAll("_", " ");
    return name[0].toUpperCase() + name.slice(1);
  };
  const timestamp = (value) => new Date(value).toLocaleString();
  const number = (value) => value.toLocaleString();
  let code = "";
  let hosts = [];
  let selected = null;
  let current = [];
  let busy = false;

  async function request(path, body) {
    const headers = { Authorization: "Bearer " + code };
    if (body) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method: body ? "POST" : "GET",
      headers,
      body: body ? JSON.stringify(body) : undefined,
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      mode: "same-origin",
    });
    if (!response.ok) throw new Error((await response.text()).trim());
    return response.json();
  }

  function route(host) {
    return host.destination + (host.bastion ? " via " + host.bastion : "");
  }

  function drawInventory() {
    const list = byID("hosts");
    list.replaceChildren();
    for (const host of hosts) {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.disabled = busy;
      button.setAttribute("aria-pressed", String(selected?.id === host.id));
      const name = document.createElement("span");
      const destination = document.createElement("span");
      name.className = "host-name";
      destination.className = "host-destination";
      name.textContent = host.id;
      destination.textContent = route(host);
      button.append(name, destination);
      button.addEventListener("click", () => {
        selectHost(host);
        byID("host-title").focus();
      });
      item.append(button);
      list.append(item);
    }
    text("inventory-count", hosts.length === 1 ? "1 registered host" : number(hosts.length) + " registered hosts");
    show("inventory-empty", hosts.length === 0);
  }

  function selectHost(host) {
    selected = host;
    current = [];
    byID("findings").replaceChildren();
    byID("configuration").replaceChildren();
    text("host-title", host ? host.id : "Host assessment");
    text("host-route", host ? [route(host), host.environment, ...(host.groups || []), ...(host.tags || [])].filter(Boolean).join(" · ")
      : "Select a registered host from the inventory.");
    byID("assess").disabled = !host;
    notice("assessment-status", "");
    show("empty-report", Boolean(host));
    show("report", false);
    drawInventory();
  }

  async function reloadInventory() {
    hosts = (await request("/api/inventory")).hosts;
    selectHost(hosts.find((host) => host.id === selected?.id) || hosts[0] || null);
  }

  byID("unlock-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = byID("access-code");
    code = input.value.trim();
    input.value = "";
    notice("unlock-status", "");
    byID("unlock-button").disabled = true;
    try {
      await reloadInventory();
      show("unlock", false);
      show("workspace", true);
      byID("host-title").focus();
    } catch (error) {
      code = "";
      notice("unlock-status", error.message);
      input.focus();
    } finally {
      byID("unlock-button").disabled = false;
    }
  });

  byID("reload").addEventListener("click", async () => {
    byID("reload").disabled = true;
    byID("assess").disabled = true;
    try {
      await reloadInventory();
    } catch (error) {
      notice("assessment-status", error.message);
    } finally {
      byID("reload").disabled = false;
      byID("assess").disabled = !selected;
    }
  });

  byID("assess").addEventListener("click", async () => {
    if (!selected || busy) return;
    busy = true;
    byID("assess").disabled = true;
    byID("reload").disabled = true;
    drawInventory();
    byID("assess").textContent = "Assessing…";
    notice("assessment-status", "Reading package and configuration evidence over SSH.");
    show("report", false);
    show("empty-report", false);
    try {
      const report = await request("/api/assessment", { host_id: selected.id });
      notice("assessment-status", "");
      drawReport(report);
    } catch (error) {
      notice("assessment-status", error.message);
    } finally {
      busy = false;
      byID("assess").textContent = "Run assessment";
      byID("assess").disabled = false;
      byID("reload").disabled = false;
      drawInventory();
    }
  });

  function cell(row, value) {
    const td = document.createElement("td");
    td.textContent = value;
    row.append(td);
    return td;
  }

  function badge(row, value) {
    const badge = document.createElement("span");
    badge.className = "pill";
    badge.dataset.priority = value;
    badge.textContent = label(value);
    cell(row, "").append(badge);
  }

  function drawFindings() {
    const filter = byID("finding-filter").value.trim().toLowerCase();
    const visible = current.filter((item) => [item.package, item.advisory, item.priority]
      .some((value) => value.toLowerCase().includes(filter)));
    const rows = document.createDocumentFragment();
    for (const item of visible) {
      const row = document.createElement("tr");
      badge(row, item.priority);
      const pkg = document.createElement("small");
      pkg.textContent = item.package;
      cell(row, item.advisory).append(pkg);
      cell(row, item.installed);
      cell(row, item.fixed || "—");
      cell(row, item.result === "unknown" ? "Unknown" : "Affected");
      rows.append(row);
    }
    byID("findings").replaceChildren(rows);
    text("visible-findings", number(visible.length) + " shown");
  }

  byID("finding-filter").addEventListener("input", drawFindings);

  function drawReport(report) {
    const packages = report.packages;
    const covered = packages?.coverage === "package_matches_only";
    const evidence = packages ? [packages.release.distribution, packages.release.version, packages.release.codename,
      packages.release.status ? label(packages.release.status) : "", "Observed " + timestamp(packages.observed_at)]
      .filter(Boolean).join(" · ") : "";
    text("package-evidence", evidence);
    let packageNotice = report.package_error || "";
    if (packages && !covered) {
      packageNotice = packages.coverage === "unavailable"
        ? "No cached vendor data for this release. Prepare it with the intelligence fetch command, then reassess."
        : "This distribution or release is outside the available advisory coverage.";
    } else if (covered) {
      const messages = [];
      if (packages.freshness !== "fresh") messages.push("Advisory data: " + label(packages.freshness || "unknown") + ". Review its freshness before acting.");
      if (packages.skipped_definitions) messages.push(number(packages.skipped_definitions) + " vendor definitions were outside supported coverage.");
      packageNotice = messages.join(" ");
      const date = packages.feed_fetched_at ? " · Feed fetched " + timestamp(packages.feed_fetched_at) : "";
      const matched = packages.matched_packages === 1 ? "1 package matched" : number(packages.matched_packages) + " packages matched";
      text("package-evidence", evidence + date + " · " + matched);
    }
    notice("package-notice", packageNotice);
    show("package-counts", Boolean(packages));
    if (packages) {
      text("installed", number(packages.installed_packages));
      text("affected", covered ? number(packages.affected) : "—");
      text("unresolved", covered ? number(packages.needs_review) : "—");
    }

    current = packages?.findings || [];
    byID("finding-filter").value = "";
    drawFindings();
    show("findings-view", current.length > 0);
    const total = (packages?.affected || 0) + (packages?.needs_review || 0);
    show("findings-empty", Boolean(covered) && (total === 0 || current.length < total));
    text("findings-empty", total === 0 ? "No affected or unresolved matches in this snapshot."
      : current.length < total ? "Showing the first " + number(current.length) + " of " + number(total) + " findings by priority." : "");

    const configuration = report.configuration;
    text("configuration-evidence", configuration ? configuration.profile + " · Observed " + timestamp(configuration.observed_at) : "");
    notice("configuration-notice", report.configuration_error || "");
    show("configuration-view", Boolean(configuration));
    const checks = document.createDocumentFragment();
    for (const check of configuration?.checks || []) {
      const row = document.createElement("tr");
      cell(row, check.key);
      cell(row, check.expected);
      cell(row, check.observed || "—");
      badge(row, check.result);
      checks.append(row);
    }
    byID("configuration").replaceChildren(checks);
    show("report", true);
  }
})();
