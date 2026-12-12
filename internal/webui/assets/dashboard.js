"use strict";

import { initializeMaintenance } from "/maintenance.js";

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
  const browserSessionKey = "serverupdateops.remembered-sign-in";
  let savedPasswords = {};
  let hosts = [];
  let selected = null;
  let current = [];
  let currentFreshness;
  let currentAPTCandidates = false;
  let busy = false;
  const maintenance = initializeMaintenance(request, (report) => {
    if (report.host_id === selected?.id) {
      byID("show-assessment").click();
      drawReport(report);
    }
  }, (area) => {
    if (!byID("maintenance-page").hidden) setWorkspaceArea(area);
  });

  const passwordActions = new Set([
    "vendor-detect", "vendor-refresh", "apt-list-updates", "apt-fix-check", "apt-fix-plan", "docker-inventory", "docker-check-all", "docker-check-update", "docker-compare", "docker-find-tags", "docker-plan",
    "docker-approve", "docker-start", "docker-reconcile", "docker-access-review", "docker-access-grant", "apt-plan", "apt-approve", "apt-start", "apt-continue",
    "apt-reconcile", "apt-helper-install", "apt-helper-setup", "compose-register", "compose-plan", "compose-approve", "compose-start",
    "compose-reconcile", "compose-rollback",
    "agent-state", "agent-install", "agent-reenroll", "agent-latest", "agent-apt-refresh", "agent-apt-upgrade", "agent-apt-upgrade-selected", "agent-apt-fix", "agent-image-readiness", "agent-compose-stack-update", "agent-image-update",
  ]);
  const sudoActions = new Set(["apt-start", "apt-continue", "apt-reconcile", "apt-helper-install", "docker-access-grant", "agent-install", "agent-reenroll"]);
  const remembered = new Map();
  const passwordAttempts = new Map();
  const rootRoute = (host) => host.destination.startsWith("root@");
  const routeKey = (host) => JSON.stringify([host.id, host.destination, host.bastion || "", host.registration || "", host.host_key || ""]);
  const credentialRoute = (host) => ({
    host_id: host.id, destination: host.destination, bastion: host.bastion || "",
    registration: host.registration || undefined,
  });
  const keyringRoles = (host) => Object.hasOwn(savedPasswords, host.id) ? savedPasswords[host.id] : {};
  window.addEventListener("pagehide", () => {
    remembered.clear();
    passwordAttempts.clear();
  });

  function passwordEntries(choices, sudo) {
    const entries = new Map();
    for (const host of choices) {
      const roles = remembered.get(routeKey(host));
      const ssh = roles?.ssh || "";
      const needsSudo = sudo && !rootRoute(host);
      const elevation = needsSudo ? roles?.sudo || "" : "";
      const saved = keyringRoles(host);
      const savedSSH = !ssh && Boolean(saved.ssh);
      const savedSudo = needsSudo && !elevation && Boolean(saved.sudo);
      if (ssh || elevation || savedSSH || savedSudo) entries.set(route(host), {
        ...credentialRoute(host), ssh_password: ssh, sudo_password: elevation,
        saved_ssh: savedSSH, saved_sudo: savedSudo,
      });
    }
    return [...entries.values()];
  }

  function discardRejected(attempt, role) {
    if (role !== "ssh" && role !== "sudo") return;
    for (const {key, roles, sent} of attempt || []) {
      if (!roles || remembered.get(key) !== roles || !sent[role]) continue;
      delete roles[role];
      if (roles.ssh === undefined && roles.sudo === undefined) remembered.delete(key);
    }
  }

  async function request(path, body, targetIDs) {
    const headers = {Authorization: "Bearer " + code};
    if (body) headers["Content-Type"] = "application/json";
    const action = path.split("/").at(-1);
    const prompts = path === "/api/assessment" || action === "ssh-check" || passwordActions.has(action);
    let credentials = [];
    if (body && prompts) {
      const id = body.host_id || body.target?.host_id;
      const ids = targetIDs || (id ? [id] : undefined);
      const choices = ids ? [...new Set(ids)].map((id) => hosts.find((host) => host.id === id)) : hosts.slice();
      if (choices.some((host) => !host)) throw new Error("Refresh the inventory and review the operation's server routes.");
      const sudo = sudoActions.has(action) && choices.some((host) => !rootRoute(host));
      credentials = passwordEntries(choices, sudo);
    }
    const attempt = credentials.map((item) => {
      const host = hosts.find((entry) => entry.id === item.host_id);
      const key = routeKey(host);
      const roles = remembered.get(key);
      const sent = {ssh: Boolean(item.ssh_password), sudo: Boolean(item.sudo_password)};
      return {key, roles, sent};
    });
    if (credentials.length) headers["X-ServerUpdateOps-Passwords"] = "1";
    const sent = fetch(path, {
      method: body ? "POST" : "GET",
      headers,
      body: body ? JSON.stringify(credentials.length ? {...body, credentials} : body) : undefined,
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      mode: "same-origin",
    });
    for (const item of credentials) item.ssh_password = item.sudo_password = "";
    const response = await sent;
    if (!response.ok) {
      discardRejected(attempt, response.headers.get("X-ServerUpdateOps-Rejected-Password"));
      const error = new Error((await response.text()).trim());
      error.status = response.status;
      throw error;
    }
    const result = await response.json();
    if (result?.running && body && result.id) {
      passwordAttempts.clear();
      passwordAttempts.set(result.id, attempt);
    } else if (result?.id && !result.running) {
      discardRejected(body ? attempt : passwordAttempts.get(result.id), result.error_code?.replace("_auth_failed", ""));
      passwordAttempts.delete(result.id);
    }
    return result;
  }

  function route(host) {
    return host.destination + (host.bastion ? " via " + host.bastion : "");
  }

  function drawInventory() {
    const list = byID("hosts");
    const inventory = byID("workspace-inventory");
    const scrollTop = inventory.scrollTop;
    const editControl = byID("host-edit-control").content.firstElementChild;
    list.replaceChildren();
    for (const host of hosts) {
      const item = document.createElement("li");
      const active = selected?.id === host.id;
      item.classList.toggle("selected", active);
      const button = document.createElement("button");
      button.className = "host-select";
      button.type = "button";
      button.disabled = busy;
      button.setAttribute("aria-pressed", String(active));
      const name = document.createElement("span");
      const destination = document.createElement("span");
      name.className = "host-name";
      destination.className = "host-destination";
      name.textContent = host.id;
      destination.textContent = route(host);
      button.append(name, destination);
      button.addEventListener("click", () => {
        if (active) return;
        selectHost(host);
        list.querySelector('.host-select[aria-pressed="true"]').focus({preventScroll: true});
      });
      const edit = editControl.cloneNode(true);
      edit.disabled = busy;
      edit.title = "Edit " + host.id;
      edit.setAttribute("aria-label", edit.title);
      edit.addEventListener("click", () => openHostForm(host));
      item.append(button, edit);
      list.append(item);
    }
    text("inventory-count", hosts.length === 1 ? "1 registered host" : number(hosts.length) + " registered hosts");
    show("inventory-empty", hosts.length === 0);
    inventory.scrollTop = scrollTop;
  }

  function selectHost(host) {
    if (selected?.id !== host?.id) byID("workspace-detail").scrollTop = 0;
    selected = host;
    current = [];
    maintenance.setHost(host);
    byID("findings").replaceChildren();
    byID("configuration").replaceChildren();
    text("host-title", host ? host.id : "Host assessment");
    text("host-route", host ? [route(host), host.environment, ...(host.groups || []), ...(host.tags || [])].filter(Boolean).join(" · ")
      : "Select a registered host from the inventory.");
    byID("assess").disabled = busy || !host;
    notice("assessment-status", "");
    show("empty-report", Boolean(host));
    show("report", false);
    drawInventory();
  }

  function setBusy(value) {
    busy = value;
    byID("reload").disabled = busy;
    byID("add-host").disabled = busy;
    byID("assess").disabled = busy || !selected;
    byID("delete-host").disabled = busy;
    byID("test-ssh").disabled = busy || !previousHost;
    byID("fetch-assessment-vendor").disabled = busy || !selected;
    for (const button of byID("findings").querySelectorAll("button")) button.disabled = busy;
    drawInventory();
  }

  async function reloadInventory() {
    const inventory = await request("/api/inventory");
    hosts = inventory.hosts;
    savedPasswords = inventory.saved_passwords || {};
    text("client-build", inventory.client_build || "");
    show("client-build", Boolean(inventory.client_build));
    show("open-client-update", Boolean(inventory.client_update));
    show("remember-sign-in-choice", inventory.remember_sign_in);
    selectHost(hosts.find((host) => host.id === selected?.id) || hosts[0] || null);
  }

  let approvedClientVersion = "";
  const clientDialog = byID("client-update-dialog");
  byID("open-client-update").addEventListener("click", async () => {
    approvedClientVersion = "";
    show("install-client-update", false);
    show("client-update-offer", false);
    clientDialog.showModal();
    try {
      const status = await request("/api/client-update");
      text("client-update-status", status.detail || (status.state === "installing"
        ? "Installing " + status.version + "…" : "Installed build · " + byID("client-build").textContent));
    } catch (error) {
      text("client-update-status", error.message);
    }
  });

  byID("check-client-update").addEventListener("click", async () => {
    byID("check-client-update").disabled = true;
    show("install-client-update", false);
    show("client-update-offer", false);
    approvedClientVersion = "";
    text("client-update-status", "Checking the latest stable release…");
    try {
      const release = await request("/api/client-update", {});
      text("client-update-status", "Latest stable release · " + release.latest);
      if (release.available) {
        approvedClientVersion = release.latest;
        text("client-update-offer", "The signed release will replace this workstation's client and restart the dashboard.");
        text("install-client-update", "Install " + release.latest);
        show("client-update-offer", true);
        show("install-client-update", true);
      }
    } catch (error) {
      text("client-update-status", error.message);
    } finally {
      byID("check-client-update").disabled = false;
    }
  });

  byID("install-client-update").addEventListener("click", async () => {
    if (!approvedClientVersion) return;
    const version = approvedClientVersion;
    approvedClientVersion = "";
    show("install-client-update", false);
    try {
      await request("/api/client-update", {approve_version: version});
      text("client-update-status", "Installing " + version + ". Reload the dashboard after it restarts to see the result.");
    } catch (error) {
      text("client-update-status", error.message);
    }
  });

  function openWorkspace() {
    show("unlock", false);
    document.body.classList.add("workspace-open");
    show("workspace", true);
    show("workspace-nav", true);
    show("sign-out", true);
    focusViewTitle("host-title");
  }

  function browserStorage(action, value) {
    try {
      if (action === "get") return localStorage.getItem(browserSessionKey);
      if (action === "clear") return localStorage.removeItem(browserSessionKey);
      localStorage.setItem(browserSessionKey, value);
      return true;
    } catch {
      return false;
    }
  }

  byID("sign-out").addEventListener("click", async () => {
    if (busy) return;
    const remembered = browserStorage("get");
    if (remembered && remembered === code) {
      try {
        await request("/api/browser-session", {remember: false});
      } catch (error) {
        if (error.status !== 401) {
          notice("assessment-status", error.message);
          return;
        }
      }
    }
    browserStorage("clear");
    window.location.reload();
  });

  byID("unlock-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const input = byID("access-code");
    code = input.value.trim();
    input.value = "";
    notice("unlock-status", "");
    byID("unlock-button").disabled = true;
    try {
      await reloadInventory();
      if (byID("remember-sign-in").checked && !byID("remember-sign-in-choice").hidden) {
        const session = await request("/api/browser-session", {remember: true});
        code = session.token;
        if (!browserStorage("set", code)) {
          await request("/api/browser-session", {remember: false});
          throw new Error("This browser blocks remembered sign-in. Uncheck the option to continue.");
        }
      }
      openWorkspace();
    } catch (error) {
      code = "";
      notice("unlock-status", error.message);
      input.focus();
    } finally {
      byID("unlock-button").disabled = false;
    }
  });

  byID("reload").addEventListener("click", async () => {
    if (busy) return;
    setBusy(true);
    try {
      await reloadInventory();
    } catch (error) {
      notice("assessment-status", error.message);
    } finally {
      setBusy(false);
    }
  });

  const dialog = byID("host-dialog");
  const hostForm = byID("host-form");
  const hostInput = (field) => byID("new-host-" + field).value.trim();
  const labels = (field) => hostInput(field).split(",").map((label) => label.trim()).filter(Boolean);
  let previousHost = null;

  function openHostForm(host) {
    if (busy) return;
    previousHost = host;
    notice("inventory-action-status", "");
    hostForm.reset();
    for (const panel of dialog.querySelectorAll("details")) panel.open = false;
    text("add-host-title", host ? "Edit server" : "Add server");
    text("save-host", host ? "Save changes" : "Add server");
    show("delete-host", Boolean(host));
    show("host-keyring", Boolean(host));
    show("host-ssh-test", Boolean(host));
    byID("test-ssh").disabled = !host;
    notice("host-ssh-status", "");
    if (host) refreshKeyringFields(host);
    text("host-id-help", host ? "Changing the Host ID requires new plans. Saved records keep the old ID."
      : "A name you choose for the inventory. Use lowercase letters, numbers, hyphens or underscores.");
    if (host) {
      const separator = host.destination.indexOf("@");
      byID("new-host-id").value = host.id;
      byID("new-host-user").value = separator < 0 ? "" : host.destination.slice(0, separator);
      byID("new-host-destination").value = host.destination.slice(separator + 1);
      byID("new-host-bastion").value = host.bastion || "";
      byID("new-host-key").value = host.host_key || "";
      byID("new-host-environment").value = host.environment || "";
      byID("new-host-groups").value = (host.groups || []).join(", ");
      byID("new-host-tags").value = (host.tags || []).join(", ");
      byID("host-optional").open = Boolean(host.bastion || host.environment || host.groups?.length || host.tags?.length);
    }
    notice("add-host-status", "");
    dialog.showModal();
    if (host) byID("new-host-destination").focus();
  }

  function refreshKeyringFields(host) {
    const saved = keyringRoles(host);
    show("forget-keyring", Boolean(saved.ssh || saved.sudo));
    show("forget-temporary-passwords", remembered.has(routeKey(host)));
    byID("keyring-ssh").placeholder = saved.ssh ? "Saved in Linux keyring" : "";
    byID("keyring-sudo").placeholder = saved.sudo ? "Saved in Linux keyring" : "";
    show("keyring-sudo-label", !rootRoute(host));
    show("keyring-sudo", !rootRoute(host));
    notice("keyring-status", "");
  }

  async function changeKeyringSettings(host, submitted) {
    const roles = await request("/api/inventory/passwords", {
      ...credentialRoute(host), reviewed_host_key: host.host_key || "", ...submitted,
    });
    if (roles.ssh || roles.sudo) {
      savedPasswords = {...savedPasswords, [host.id]: roles};
    } else {
      delete savedPasswords[host.id];
    }
  }

  function sameSavedSSHRoute(host) {
    const editedUser = hostInput("user");
    const editedAddress = hostInput("destination");
    const editedRoute = editedUser ? editedUser + "@" + editedAddress : editedAddress;
    return editedRoute === host.destination && hostInput("bastion") === (host.bastion || "") &&
      hostInput("key") === (host.host_key || "") && hostInput("id") === host.id;
  }

  async function updateKeyring(forget, temporary = false) {
    const host = previousHost;
    if (busy || !host) return;
    if (!forget && !sameSavedSSHRoute(host)) {
      notice("keyring-status", "Save the server's connection details before saving passwords.");
      return;
    }
    const ssh = byID("keyring-ssh");
    const sudo = byID("keyring-sudo");
    if (!forget && !ssh.value && !sudo.value) {
      notice("keyring-status", "Enter an SSH password or a sudo password.");
      return;
    }
    if (temporary) {
      const key = routeKey(host);
      const prior = remembered.get(key);
      if (!prior && remembered.size >= 32) remembered.delete(remembered.keys().next().value);
      remembered.set(key, {ssh: ssh.value || prior?.ssh, sudo: sudo.value || prior?.sudo});
      ssh.value = "";
      sudo.value = "";
      refreshKeyringFields(host);
      notice("keyring-status", "Passwords will be used until this tab is closed or reloaded.");
      return;
    }
    setBusy(true);
    byID("save-keyring").disabled = true;
    byID("forget-keyring").disabled = true;
    try {
      const submitted = forget ? {forget: true} : {ssh_password: ssh.value, sudo_password: sudo.value};
      ssh.value = "";
      sudo.value = "";
      await changeKeyringSettings(host, submitted);
      remembered.delete(routeKey(host));
      refreshKeyringFields(host);
      notice("keyring-status", forget ? "Saved passwords removed." : "Passwords saved in the Linux keyring.");
    } catch (error) {
      notice("keyring-status", error.message);
    } finally {
      byID("save-keyring").disabled = false;
      byID("forget-keyring").disabled = false;
      setBusy(false);
    }
  }

  byID("save-keyring").addEventListener("click", () => updateKeyring(false));
  byID("forget-keyring").addEventListener("click", () => updateKeyring(true));
  byID("use-temporary-passwords").addEventListener("click", () => updateKeyring(false, true));
  byID("forget-temporary-passwords").addEventListener("click", () => {
    if (!previousHost || busy) return;
    remembered.delete(routeKey(previousHost));
    refreshKeyringFields(previousHost);
    notice("keyring-status", "Temporary passwords cleared.");
  });
  dialog.addEventListener("close", () => {
    byID("keyring-ssh").value = "";
    byID("keyring-sudo").value = "";
  });

  byID("add-host").addEventListener("click", () => openHostForm(null));

  byID("cancel-host").addEventListener("click", () => dialog.close());
  dialog.addEventListener("cancel", (event) => {
    if (busy) event.preventDefault();
  });

  for (const input of ["id", "destination", "user", "bastion", "key"]) {
    byID("new-host-" + input).addEventListener("input", () => notice("host-ssh-status", ""));
  }

  byID("test-ssh").addEventListener("click", async () => {
    const host = previousHost;
    if (!host || busy || !dialog.open) return;
    if (!sameSavedSSHRoute(host)) {
      notice("host-ssh-status", "Save the connection changes before testing SSH.");
      return;
    }
    setBusy(true);
    byID("save-host").disabled = true;
    byID("cancel-host").disabled = true;
    notice("host-ssh-status", "Testing SSH…");
    try {
      const {facts} = await request("/api/inventory/ssh-check", {host_id: host.id});
      const platform = [facts.os_id, facts.os_version, facts.os_codename, facts.architecture].filter(Boolean).join(" ");
      if (sameSavedSSHRoute(host)) {
        notice("host-ssh-status", "SSH connection verified" + (platform ? " · " + platform : "."));
      }
    } catch (error) {
      if (sameSavedSSHRoute(host)) notice("host-ssh-status", error.message);
    } finally {
      byID("save-host").disabled = false;
      byID("cancel-host").disabled = false;
      setBusy(false);
    }
  });

  hostForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy) return;
    const address = hostInput("destination");
    const user = hostInput("user");
    if (user && address.includes("@")) {
      notice("add-host-status", "Use the separate username field or enter user@host as the address.");
      byID("new-host-destination").focus();
      return;
    }
    setBusy(true);
    byID("save-host").disabled = true;
    byID("cancel-host").disabled = true;
    notice("add-host-status", "");
    try {
      const entry = {
        id: hostInput("id"),
        destination: user ? user + "@" + address : address,
        bastion: hostInput("bastion"),
        host_key: byID("new-host-key").value.trim(),
        environment: hostInput("environment"),
        groups: labels("groups"),
        tags: labels("tags"),
      };
      const added = previousHost
        ? await request("/api/inventory/hosts/edit", {before: previousHost, after: entry})
        : await request("/api/inventory/hosts", entry);
      if (previousHost && routeKey(previousHost) !== routeKey(added)) {
        delete savedPasswords[previousHost.id];
        remembered.delete(routeKey(previousHost));
      }
      hosts = [...hosts.filter((host) => host.id !== (previousHost?.id ?? added.id)), added]
        .sort((left, right) => left.id.localeCompare(right.id));
      dialog.close();
      if (!previousHost || selected?.id === previousHost.id) selectHost(added);
      notice("inventory-action-status", previousHost ? "Changes saved." : "Server added.");
      byID("host-title").focus();
    } catch (error) {
      notice("add-host-status", error.message);
    } finally {
      byID("save-host").disabled = false;
      byID("cancel-host").disabled = false;
      setBusy(false);
    }
  });

  const deleteDialog = byID("delete-host-dialog");
  const deleteForm = byID("delete-host-form");
  const deleteConfirmation = byID("delete-host-confirmation");
  const cancelDelete = byID("cancel-delete-host");
  const confirmDelete = byID("confirm-delete-host");
  let hostToDelete = null;

  byID("delete-host").addEventListener("click", () => {
    if (!previousHost || busy || !dialog.open) return;
    hostToDelete = previousHost;
    deleteForm.reset();
    notice("delete-host-status", "");
    text("delete-host-target", hostToDelete.id + " · " + route(hostToDelete));
    deleteDialog.showModal();
  });
  cancelDelete.addEventListener("click", () => deleteDialog.close());
  deleteDialog.addEventListener("cancel", (event) => {
    if (busy) event.preventDefault();
  });

  deleteForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || !hostToDelete) return;
    const confirm = deleteConfirmation.value.trim();
    if (confirm !== hostToDelete.id) {
      notice("delete-host-status", "Type the exact Host ID to confirm.");
      deleteConfirmation.focus();
      return;
    }
    setBusy(true);
    cancelDelete.disabled = true;
    confirmDelete.disabled = true;
    notice("delete-host-status", "");
    let removed = false;
    try {
      await request("/api/inventory/hosts/delete", {before: hostToDelete, confirm});
      hosts = hosts.filter((host) => host.id !== hostToDelete.id);
      remembered.delete(routeKey(hostToDelete));
      delete savedPasswords[hostToDelete.id];
        deleteDialog.close();
      dialog.close();
      if (selected?.id === hostToDelete.id) selectHost(hosts[0] || null);
      notice("inventory-action-status", hostToDelete.id + " was removed from the local inventory.");
      removed = true;
    } catch (error) {
      notice("delete-host-status", error.message);
    } finally {
      cancelDelete.disabled = false;
      confirmDelete.disabled = false;
      setBusy(false);
      if (removed) byID(selected ? "host-title" : "add-host").focus();
    }
  });

  byID("assess").addEventListener("click", async () => {
    if (!selected || busy) return;
    setBusy(true);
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
      byID("assess").textContent = "Run assessment";
      setBusy(false);
    }
  });

  function focusViewTitle(id) {
    byID("workspace-detail").scrollTop = 0;
    byID(id).focus({preventScroll: true});
  }

  function setWorkspaceArea(area) {
    const overview = area === "overview";
    show("assessment-page", overview);
    show("maintenance-page", !overview);
    byID("show-assessment").setAttribute("aria-pressed", String(overview));
    byID("show-maintenance").setAttribute("aria-pressed", String(area === "packages"));
    byID("show-containers").setAttribute("aria-pressed", String(area === "containers"));
  }

  function openMaintenance(resume, area = "packages") {
    setWorkspaceArea(area);
    maintenance.openArea(area);
    focusViewTitle("maintenance-title");
    if (resume) maintenance.resume().then(() => maintenance.checkHostAgent());
  }
  byID("show-maintenance").addEventListener("click", () => openMaintenance(true));
  byID("show-containers").addEventListener("click", () => openMaintenance(true, "containers"));

  byID("show-assessment").addEventListener("click", () => {
    setWorkspaceArea("overview");
    focusViewTitle("host-title");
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
      cell(row, item.installed + " (" + item.version_basis + ")");
      const fix = cell(row, item.fixed || "No fixed version reported");
      if (item.ubuntu_esm) {
        const source = document.createElement("small");
        source.textContent = "Ubuntu Pro (ESM)";
        fix.append(source);
      }
      const evidence = cell(row, item.result === "unknown" ? "Unknown" : "Affected");
      if (currentAPTCandidates && item.result === "affected") {
        const candidate = document.createElement("small");
        candidate.textContent = item.apt_candidate
          ? "Cached APT candidate " + item.apt_candidate + (item.candidate_reaches_fix ? " reaches the vendor fix" : "")
          : "No newer package in the cached APT indexes";
        evidence.append(candidate);
      }
      if (item.result === "affected" && item.fixed && currentFreshness === "fresh") {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "secondary";
        button.textContent = item.candidate_reaches_fix ? "Review APT fix" : "Check APT fix";
        button.disabled = busy;
        button.addEventListener("click", () => {
          if (!selected || busy) return;
          openMaintenance(false);
          maintenance.checkFinding(item);
        });
        cell(row, "").append(button);
      } else {
        cell(row, currentFreshness !== "fresh" ? "Refresh vendor data"
          : !item.fixed ? "No vendor fix reported" : "Review advisory evidence");
      }
      rows.append(row);
    }
    byID("findings").replaceChildren(rows);
    text("visible-findings", number(visible.length) + " shown");
  }

  byID("finding-filter").addEventListener("input", drawFindings);
  byID("fetch-assessment-vendor").addEventListener("click", () => {
    if (busy || !selected) return;
    openMaintenance(false);
    maintenance.refreshVendorFromAssessment();
  });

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
        ? "No vendor data for this release is cached on this workstation. Package findings are unavailable."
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
    show("fetch-assessment-vendor", Boolean(packages && (packages.coverage === "unavailable" ||
      (covered && packages.freshness !== "fresh"))));
    show("package-counts", Boolean(packages));
    if (packages) {
      text("installed", number(packages.installed_packages));
      text("affected", covered ? number(packages.affected) : "—");
      text("unresolved", covered ? number(packages.needs_review) : "—");
    }

    current = packages?.findings || [];
    currentFreshness = packages?.freshness;
    currentAPTCandidates = Boolean(packages?.apt_candidates_observed);
    byID("finding-filter").value = "";
    drawFindings();
    show("findings-view", current.length > 0);
    const total = (packages?.affected || 0) + (packages?.needs_review || 0);
    show("findings-empty", Boolean(covered) && (total === 0 || current.length < total));
    text("findings-empty", total === 0 ? "No affected or unresolved matches in this snapshot."
      : current.length < total ? "Showing the first " + number(current.length) + " of " + number(total) + " findings by priority." : "");

    const python = report.python;
    show("python-inventory", Boolean(python || report.python_error));
    text("python-summary", report.python_error || (python ? number(python.packages.length) +
      " found in local installs, the SSH user's site and pipx environments." +
      (python.truncated ? " The inventory reached its scan limit." : "") +
      " Package inventory only. APT advisory matches are shown above." : ""));
    const pythonRows = document.createDocumentFragment();
    for (const pkg of python?.packages || []) {
      const row = document.createElement("tr");
      cell(row, pkg.name);
      cell(row, pkg.version);
      cell(row, {local: "Local installation", user: "SSH user site", pipx: "pipx"}[pkg.scope]);
      pythonRows.append(row);
    }
    byID("python-packages").replaceChildren(pythonRows);
    show("python-packages-view", Boolean(python?.packages.length));

    const configuration = report.configuration;
    text("configuration-evidence", configuration ? configuration.profile + " · Observed " + timestamp(configuration.observed_at) : "");
    const denied = configuration?.checks?.some((check) => check.result === "permission_denied");
    notice("configuration-notice", report.configuration_error ||
      (denied ? "The SSH account could not read one or more kernel settings. Their values are unverified. This assessment uses the account's ordinary permissions." : ""));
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

  code = browserStorage("get") || "";
  if (code) {
    byID("unlock-button").disabled = true;
    reloadInventory().then(openWorkspace).catch((error) => {
      code = "";
      if (error.status === 401) browserStorage("clear");
      else notice("unlock-status", "Could not restore your sign-in. Reload or enter the current access code.");
    }).finally(() => { byID("unlock-button").disabled = false; });
  }
})();
