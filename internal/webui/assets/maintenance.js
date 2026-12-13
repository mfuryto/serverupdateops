"use strict";

export function describeImageStage(stage) {
  return {
    pulling_image: "Downloading the approved image",
    replacing_container: "Replacing the container",
    verifying_image: "Verifying the running container and image",
    restoring_image: "Restoring the previous image",
  }[stage] || "";
}

export function initializeMaintenance(request, showAssessment, showArea) {
  const $ = (id) => document.getElementById(id);
  const form = (id) => $(id).elements;
  const value = (fields, name) => fields.namedItem(name).value.trim();
  const lines = (raw) => raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const show = (id, visible) => { $(id).hidden = !visible; };
  const setText = (id, text) => { $(id).textContent = text; };
  const dialog = $("maintenance-dialog");
  const confirmation = $("maintenance-confirmation");
  const hostAgentDialog = $("host-agent-dialog");
  const historyDialog = $("update-history-dialog");
  let workflow = "apt";
  let containerWorkflow = "compose";
  let updateView = "packages";
  const kind = () => workflow;
  const workflowButtons = $("update-workflows").querySelectorAll("button");
  const viewButtons = $("update-views").querySelectorAll("button");
  let host = null;
  let projects = [];
  let history = {};
  let busy = false;
  let reviewedPlan;
  let reviewedRollout;
  let aptPreview;
  let pending;
  let detected;
  let detectionError = "";
  let detectionAttempted = false;
  let detecting = false;
  let vendorAssessment;
  let updates;
  let finding;
  let reviewedFix;
  let dockerInventory;
  let dockerChecks;
  let dockerSelection;
  let dockerCandidate;
  let dockerRecord;
  let dockerAccess;
  let dockerAccessNeeded = false;
  let helperSetup;
  let agentReady = false;
  let agentStatus;
  let agentCheck;
  let displayedAPTReport;
  let aptAgentAction = "";
  let aptProgress;
  let aptAgentReport;
  let aptSecurityFixes = new Set();
  const selectedAPT = new Set();
  const selectedCompose = new Set();
  let composeScanAttempted = false;
  let composeStackResult;
  let composeStackProgress;
  const maxComposeServices = 16;
  let dockerIssuer = "";

  const targetOf = (entry) => ({host_id: entry.id, destination: entry.destination,
    bastion: entry.bastion || "", registration: entry.registration || undefined});
  const selector = (pkg, arch) => arch === "all" ? pkg : pkg + ":" + arch;
  const planFields = () => form("apt-plan-form");
  const securityOnly = () => planFields().namedItem("security-only").checked;
  const isAgentAPT = (action) => ["agent-apt-upgrade", "agent-apt-upgrade-selected", "agent-apt-refresh", "agent-apt-fix"].includes(action);

  function drawFix() {
    show("apt-fix-view", kind() === "apt" && Boolean(finding));
    show("apply-apt-fix", agentReady && reviewedFix?.status === "candidate_fixes");
    $("apply-apt-fix").disabled = busy || !finding || Boolean(aptAgentReport?.pending);
    planFields().namedItem("package").readOnly = Boolean(finding);
    planFields().namedItem("artifact").readOnly = Boolean(finding);
    planFields().namedItem("security-only").disabled = busy;
    $("recheck-apt-fix").disabled = busy || !finding;
    $("create-apt-plan").disabled = busy || (finding && reviewedFix?.status !== "candidate_fixes");
  }

  function clearFix() {
    if (finding) $("apt-plan-form").reset();
    finding = undefined;
    reviewedFix = undefined;
    drawFix();
  }

  function checkFix() {
    if (!finding || busy) return;
    reviewedFix = undefined;
    planFields().namedItem("artifact").value = "";
    setText("apt-fix-status", finding.advisory + " · " + finding.package + ":" + finding.architecture +
      " · Checking the cached APT candidate…");
    for (const id of ["apt-fix-vendor", "apt-fix-delivery", "apt-fix-advisory"]) show(id, false);
    run("apt-fix-check", {finding, security_only: agentReady || securityOnly()}, [finding.target.host_id]);
  }

  function showFix(result) {
    if (!sameRoute(result.finding.target, host)) return;
    finding = result.finding;
    reviewedFix = result.security_only === (agentReady || securityOnly()) ? result.check : undefined;
    planFields().namedItem("package").value = selector(finding.package, finding.architecture);
    const check = result.check;
    const detail = check.candidate ? " · APT candidate " + check.candidate : "";
    const fixed = check.fix.fixed_version;
    setText("apt-fix-vendor", fixed ? "Vendor fix version: " + fixed : "");
    show("apt-fix-vendor", Boolean(fixed));
    const esm = check.fix_delivery === "ubuntu_esm";
    const blocked = ["no_newer_candidate", "candidate_below_fix", "no_eligible_source"].includes(check.status);
    setText("apt-fix-delivery", esm ? "Available through Ubuntu Pro (ESM)." +
      (blocked ? " Check the vendor advisory for the required ESM service, then refresh the server's package lists." : "") : "");
    show("apt-fix-delivery", esm);
    const advisory = $("apt-fix-advisory");
    const url = check.advisory_url || "";
    const official = /^https:\/\/(?:ubuntu\.com\/security|security-tracker\.debian\.org\/tracker)\/CVE-[0-9]{4}-[0-9]{4,}$/.test(url);
    if (official) advisory.href = url;
    else advisory.removeAttribute("href");
    show("apt-fix-advisory", official);
    const descriptions = {
      no_fixed_version: "The vendor has not reported a fixed version.",
      no_newer_candidate: "A vendor fix exists. The server's current APT candidate does not offer an upgrade to it.",
      no_eligible_source: "No fresh, trusted APT source qualifies in the selected update scope.",
      candidate_unverified: "The exact candidate archive or source could not be verified.",
      candidate_below_fix: "The candidate's " + check.fix.version_basis + " version " + check.compared_candidate_version +
        " is below the vendor fix " + check.fix.fixed_version + ".",
      candidate_fixes: "The candidate's " + check.fix.version_basis + " version " + check.compared_candidate_version +
        " reaches the vendor fix " + check.fix.fixed_version + "." + (agentReady ? " Review the exact update before installing." : " Simulate a plan to check whether it can be applied."),
      fixed_version_installed: "The installed version " + check.installed + " reaches the vendor fix " + check.fix.fixed_version + ".",
    };
    setText("apt-fix-status", finding.advisory + " · " + finding.package + ":" + finding.architecture +
      detail + " · " + descriptions[check.status]);
    if (check.status === "candidate_fixes") planFields().namedItem("artifact").value = check.fix.archive.sha256;
    drawFix();
  }

  $("apply-apt-fix").addEventListener("click", () => {
    if (busy || !agentReady || reviewedFix?.status !== "candidate_fixes" || !sameRoute(finding?.target, host)) return;
    const pkg = finding.package + ":" + finding.architecture;
    ask("agent-apt-fix", {target: finding.target, finding, reviewed: reviewedFix}, undefined,
      "Approve security update", "Install " + pkg + " " + reviewedFix.candidate + " on " + host.id +
      " and recheck " + finding.advisory + ". APT may install required new dependencies.", false, [host.id]);
  });

  const aptKey = (entry) => JSON.stringify([entry.package, entry.architecture, entry.candidate]);

  function aptSelection() {
    return sameRoute(updates?.target, host)
      ? updates.updates.filter((pkg) => selectedAPT.has(aptKey(pkg)))
      : [];
  }

  function drawAPTSelection() {
    const rows = sameRoute(updates?.target, host) ? updates.updates : [];
    const count = aptSelection().length;
    show("apt-selection", agentReady && rows.length > 0);
    show("apt-phasing-choice", agentReady && rows.length > 0);
    $("apt-override-phasing").disabled = busy || !agentReady;
    show("apt-package-selection", agentReady);
    show("apt-package-action", !agentReady);
    const all = $("apt-select-all");
    all.checked = count > 0 && count === rows.length;
    all.indeterminate = count > 0 && count < rows.length;
    all.disabled = busy || rows.length === 0;
    setText("apt-selected-count", count + " of " + rows.length + " selected");
    const reviewing = matchesRequiredAPTSelection();
    setText("agent-apt-upgrade", reviewing ? "Review required package changes" : "Review selected updates");
    $("agent-apt-upgrade").disabled = busy || !agentReady || Boolean(aptAgentReport?.pending) || (!reviewing && count === 0);
  }

  $("apt-override-phasing").addEventListener("change", drawAPTSelection);
  $("apt-select-all").addEventListener("change", (event) => {
    if (busy || !sameRoute(updates?.target, host)) return;
    selectedAPT.clear();
    if (event.currentTarget.checked) for (const row of updates.updates) selectedAPT.add(aptKey(row));
    drawAPTUpdates();
  });

  function drawAPTUpdates() {
    const active = sameRoute(updates?.target, host);
    show("apt-updates-view", Boolean(active && updates.updates.length));
    show("apt-updates-status", Boolean(active));
    show("apt-updates-evidence", Boolean(active));
    $("list-apt-updates").disabled = busy || !host;
    const list = $("apt-updates-list");
    list.replaceChildren();
    drawAPTSelection();
    if (!active) return;
    const filter = $("apt-updates-filter").value.trim().toLowerCase();
    const rows = updates.updates.filter((row) => (row.package + ":" + row.architecture).includes(filter));
    const evidence = [
      updates.remote_hostname ? "SSH host " + updates.remote_hostname : "",
      updates.index_count === undefined ? "" : updates.index_count + " accessible package indexes",
      updates.newest_index ? "Newest index modified " + new Date(updates.newest_index).toLocaleString() : "",
      "Checked " + new Date(updates.observed_at).toLocaleString(),
    ].filter(Boolean).join(" · ");
    setText("apt-updates-evidence", evidence);
    setText("apt-updates-status", rows.length
      ? rows.length + " of " + updates.updates.length + " cached package updates"
      : updates.updates.length ? "No packages match this filter."
        : updates.index_count === 0 ? "No accessible cached APT package indexes. Refresh the indexes on this host and check again."
          : "No newer packages in the cached indexes.");
    for (const update of rows) {
      const row = element("tr", "");
      if (agentReady) {
        const cell = element("td", "");
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.setAttribute("aria-label", "Select " + update.package + " (" + update.architecture + ")");
        checkbox.checked = selectedAPT.has(aptKey(update));
        checkbox.disabled = busy;
        checkbox.addEventListener("change", () => {
          if (checkbox.checked) selectedAPT.add(aptKey(update));
          else selectedAPT.delete(aptKey(update));
          drawAPTSelection();
        });
        cell.append(checkbox);
        row.append(cell);
      }
      row.append(element("td", update.package + ":" + update.architecture),
        element("td", update.installed), element("td", update.candidate));
      const key = update.package + ":" + update.architecture + "@" + update.candidate;
      row.append(element("td", aptSecurityFixes.has(key) ? "Security fix" : "Available update"));
      const action = element("td", "");
      const button = element("button", "Plan update");
      button.type = "button";
      button.className = "secondary";
      button.disabled = busy;
      button.addEventListener("click", () => {
        clearFix();
        $("apt-plan-form").reset();
        planFields().namedItem("package").value = selector(update.package, update.architecture);
        planFields().namedItem("security-only").checked = false;
        showUpdateView("plans");
        $("apt-plan-form").requestSubmit();
      });
      if (!agentReady) {
        action.append(button);
        row.append(action);
      }
      list.append(row);
    }
  }

  function drawAPTAgentReport() {
    const report = sameRoute(aptAgentReport?.target, host) ? aptAgentReport : undefined;
    if (displayedAPTReport !== report || aptAgentAction) {
      $("apt-agent-installed").open = false;
      $("apt-skipped-packages").open = false;
      if (!aptAgentAction) $("apt-required-updates").open = Boolean(report?.receipt?.scope);
    }
    displayedAPTReport = report;
    drawAPTRequiredUpdates(aptAgentAction ? undefined : report);
    show("apt-agent-result", Boolean(aptAgentAction || report));
    const list = $("apt-agent-installed-list");
    list.replaceChildren();
    show("apt-agent-progress", Boolean(aptAgentAction));
    if (aptAgentAction || !report) {
      show("apt-agent-installed", false);
      show("apt-skipped-packages", false);
      show("apt-agent-installed-at", false);
      show("apt-agent-result-detail", false);
      const stage = {
        connecting: "Connecting to the host agent…",
        agent_running: "APT is running on the server…",
        refreshing: "Refreshing package lists from configured sources…",
        checking: "Checking the selected versions and simulating the changes…",
        installing: "Downloading and installing packages…",
        verifying: "Verifying installed versions and checking for newly failed services…",
        reassessing: "Rechecking the advisory against the installed package…",
        reloading: "Checking for remaining package updates…",
      }[aptProgress?.stage] || "Waiting for the update to start…";
      if ($("apt-agent-result-status").textContent !== stage) setText("apt-agent-result-status", stage);
      const since = Date.parse(aptProgress?.started_at);
      const seconds = Math.max(0, Math.floor((Date.now() - since) / 1000));
      setText("apt-agent-elapsed", Number.isFinite(seconds)
        ? Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0") + " elapsed" : "");
      return;
    }

    const receipt = report.receipt;
    const verified = receipt?.state === "verified" || receipt?.state === "packages_verified_with_new_failed_services";
    const packages = (verified ? receipt?.packages : report.last_verified?.receipt?.packages) || [];
    const remaining = report.updates?.updates?.length;
    const finished = new Date(report.finished_at).toLocaleString();
    const counts = (count) => count + (count === 1 ? " package" : " packages");
    let status;
    if (report.pending) {
      status = "APT outcome awaiting verification";
    } else if (requiredAPTReview(report)) {
      status = "Package changes ready for review";
    } else if (report.error) {
      status = report.action === "apt-upgrade" ? "APT upgrade could not be confirmed" : "APT refresh could not be confirmed";
    } else if (verified) {
      const dependencies = packages.filter((pkg) => !pkg.before).length;
      status = counts(packages.length - dependencies) + " updated and verified";
      if (dependencies) status += " · " + dependencies + (dependencies === 1 ? " dependency" : " dependencies") + " installed";
    } else if (receipt?.state === "current") {
      status = "No packages were installed";
    } else {
      status = "Upgrade finished without an installation receipt";
    }
    const legacyScopeError = report.error?.startsWith("The selected upgrades affect other installed packages or the plan changed.");
    const detail = [
      legacyScopeError ? "An older host agent reported a change outside the approved package selection. Check the host agent for an update, then check available packages again." : report.error,
      report.pending ? "Open Activity and choose Check outcome for this request." : "",
      report.advisory_verification && advisoryResult(report.advisory_verification),
      receipt?.override_phasing ? "Phased rollout was overridden for this selection." : "",
      remaining && receipt?.state === "current"
        ? "APT still lists " + counts(remaining) + " with newer candidates. APT did not select them for this upgrade."
        : remaining ? counts(remaining) + " with newer candidates remain." : "",
      report.check_error ? "The current candidate list could not be refreshed. " + report.check_error : "",
      receipt?.service_check === "new_failed_units" ? "One or more systemd units are newly failed." : "",
    ].filter(Boolean).join(" ");
    setText("apt-agent-result-status", status + " · " + finished);
    setText("apt-agent-result-detail", detail);
    show("apt-agent-result-detail", Boolean(detail));
    show("apt-agent-installed-at", !verified && Boolean(report.last_verified));
    if (report.last_verified) {
      setText("apt-agent-installed-at", "Last verified installation · " + new Date(report.last_verified.verified_at).toLocaleString());
    }
    const skipped = receipt?.skipped || [];
    show("apt-skipped-packages", skipped.length > 0);
    const phased = skipped.filter((pkg) => pkg.reason === "phased").length;
    setText("apt-skipped-summary", counts(skipped.length) + " skipped" + (phased ? " · " + phased + " waiting for phased rollout" : ""));
    $("apt-skipped-list").replaceChildren(...skipped.map((pkg) => element("li",
      pkg.package + " (" + pkg.architecture + "): " + ({
        held: "held on the server.",
        phased: "waiting for phased rollout.",
        candidate_changed: "candidate changed since selection.",
        not_selected: "APT could not select this version within the upgrade rules.",
      }[pkg.reason] || "skipped."))));
    show("apt-agent-installed", packages.length > 0);
    setText("apt-agent-installed-summary", counts(packages.length) + " with verified installed versions");
    for (const pkg of packages) {
      const row = element("tr", "");
      row.append(element("td", pkg.package), element("td", pkg.before || "New dependency"), element("td", pkg.after));
      list.append(row);
    }
  }

  function requiredAPTReview(report = aptAgentReport) {
    const scope = report?.receipt?.scope;
    if (!sameRoute(report?.target, host) || report?.receipt?.state !== "blocked_scope" ||
        scope?.plan_changed || !scope?.selected?.length || (report.advisory_fix && !report.fix_review)) return undefined;
    return {report, upgrades: [...scope.selected, ...(scope.additional || [])], dependencies: scope.new_dependencies || []};
  }

  function describeAPTSelection(pkg) {
    return pkg.package + ":" + pkg.architecture + " → " + pkg.candidate;
  }

  function reviewRows(review) {
    const requested = new Set((review.report.requested || review.report.receipt.scope.selected).map(aptKey));
    return [
      ...review.upgrades.map((pkg) => (requested.has(aptKey(pkg)) ? "Requested: " : "Required upgrade: ") + describeAPTSelection(pkg)),
      ...review.dependencies.map((pkg) => "New dependency: " + describeAPTSelection(pkg)),
    ];
  }

  function selectRequiredAPT() {
    const review = requiredAPTReview();
    if (!review || !sameRoute(updates?.target, host)) return;
    const available = new Set(updates.updates.map(aptKey));
    for (const pkg of review.upgrades) {
      if (available.has(aptKey(pkg))) selectedAPT.add(aptKey(pkg));
    }
    $("apt-override-phasing").checked = Boolean(review.report.receipt.override_phasing);
    $("apt-updates-filter").value = "";
  }

  function matchesRequiredAPTSelection() {
    const review = requiredAPTReview();
    if (!review || aptAgentAction ||
        $("apt-override-phasing").checked !== Boolean(review.report.receipt.override_phasing)) return false;
    const candidateKeys = new Set(review.upgrades.map(aptKey));
    const available = sameRoute(updates?.target, host)
      ? updates.updates.filter((pkg) => candidateKeys.has(aptKey(pkg))) : [];
    return available.length === selectedAPT.size && available.every((pkg) => selectedAPT.has(aptKey(pkg)));
  }

  function drawAPTRequiredUpdates(report) {
    const scope = report?.receipt?.scope;
    const review = report && requiredAPTReview(report);
    show("apt-required-updates", Boolean(scope));
    show("review-apt-required", Boolean(review));
    $("review-apt-required").disabled = busy;
    setText("apt-required-summary", review ? "Requested packages and required changes" : "APT package scope");
    const list = $("apt-required-list");
    list.replaceChildren();
    if (!scope) return;
    const labels = review ? reviewRows(review) : [
      ...(report.requested || scope.selected || []).map((pkg) => "Requested: " + describeAPTSelection(pkg)),
      ...(scope.additional || []).map((pkg) => "Required upgrade: " + describeAPTSelection(pkg)),
      ...(scope.new_dependencies || []).map((pkg) => "New dependency: " + describeAPTSelection(pkg)),
    ];
    for (const label of labels) list.append(element("li", label));
  }

  function reviewRequiredAPT() {
    const review = requiredAPTReview();
    if (!review || busy || !agentReady) return;
    const advisory = review.report.fix_review?.finding.advisory;
    const action = advisory ? "agent-apt-fix" : "agent-apt-upgrade-selected";
    const phasing = review.report.receipt.override_phasing ? " This also approves the phased rollout override." : "";
    ask(action, {target: targetOf(host), dependency_review_at: review.report.finished_at}, undefined,
      "Install reviewed package group", "Review the exact versions for " + host.id +
      (advisory ? " and recheck " + advisory + " after installation." : ".") + phasing,
      false, [host.id], reviewRows(review));
  }

  $("review-apt-required").addEventListener("click", reviewRequiredAPT);

  function advisoryResult(verification) {
    const text = {
      fixed_version_installed: "Vendor fix verified at installed version " + verification.installed_version + ".",
      still_affected: "The package still matches this advisory. Review the APT result below.",
      unverified: "The advisory could not be rechecked. Run an assessment again.",
    };
    return verification.advisory + " · " + text[verification.status];
  }

  function clearDockerComparison() {
    dockerCandidate = undefined;
    show("docker-comparison", false);
    show("docker-candidate-evidence", false);
    show("approve-agent-image-update", false);
    show("docker-to-compose", false);
    show("prepare-docker-rollout", false);
    show("docker-plan-prerequisite", false);
  }

  function clearDockerReview() {
    dockerRecord = undefined;
    show("docker-rollout-review", false);
    show("docker-rollout-actions", false);
  }

  function drawDockerInventory() {
    const active = sameRoute(dockerInventory?.target, host);
    const list = $("docker-images-list");
    list.replaceChildren();
    const standalone = $("standalone-images-list");
    standalone.replaceChildren();
    show("standalone-images-view", false);
    $("list-docker-images").disabled = busy || !host;
    $("check-all-docker-images").disabled = busy || !host;
    setText("list-docker-images", active ? "Refresh inventory only" : "Load inventory only");
    show("docker-images-status", Boolean(active));
    show("docker-scan-status", Boolean(active && dockerChecks));
    const compose = kind() === "compose";
    setText("check-all-docker-images", "Check all containers for updates");
    show("compose-stack-result", compose && sameRoute(composeStackResult?.target, host));
    show("compose-stack-history", sameRoute(composeStackResult?.target, host));
    if (!active) {
      show("docker-images-view", false);
      show("docker-advanced", false);
      show("docker-filters", false);
      return;
    }
    const inventoryRows = compose ? dockerInventory.images : dockerInventory.images.filter(({container}) => !container.compose_project);
    const selecting = compose && dockerInventory.agent;
    show("compose-stack-select-column", selecting);
    const query = $("docker-search").value.trim().toLowerCase();
    const filter = $("docker-container-filter").value;
    const rows = inventoryRows.filter(({container}) => [container.name, container.compose_project,
      container.compose_service, container.image_reference].some((field) => field?.toLowerCase().includes(query)) && (filter === "all" ||
      (filter === "running" && container.state === "running") ||
      (filter === "updates" && dockerChecks?.[container.id]?.status === "available")));
    show("docker-filters", inventoryRows.length > 0);
    $("docker-container-filter").querySelector('[value="updates"]').disabled = !dockerChecks;
    show("docker-images-view", rows.some(({container}) => !compose || container.compose_project));
    show("standalone-images-view", compose && rows.some(({container}) => !container.compose_project));
    show("docker-advanced", rows.includes(dockerSelection));
    const workload = compose ? "containers" : "standalone Docker containers";
    setText("docker-workload-column", compose ? "Service / container" : "Container");
    setText("docker-images-status", inventoryRows.length
      ? rows.length + " of " + inventoryRows.length + " " + workload + " shown" + (rows.length ? "" : " · No matches")
      : "No " + workload + " found on " + host.id + ".");
    if (dockerChecks) {
      const checks = inventoryRows.map(({container}) => dockerChecks[container.id]);
      const available = checks.filter((entry) => entry?.status === "available").length;
      const blocked = checks.filter((entry) => entry?.check?.readiness?.state === "blocked").length;
      const attention = checks.filter((entry) => entry && ["failed", "timed_out", "unverified", "untracked", "partial"].includes(entry.status)).length;
      const local = checks.filter((entry) => entry?.status === "local").length;
      const scanned = checks.filter(Boolean).length;
      setText("docker-scan-status",
        "Checked " + scanned + " of " + checks.length + " · " + available +
        " with updates" + (blocked ? " · " + blocked + " blocked" : "") +
        (local ? " · " + local + " local images without registry tags" : "") +
        (attention ? " · " + attention + " need attention" : ""));
    }
    if (compose) {
      const groups = new Map();
      for (const entry of inventoryRows) {
        const project = entry.container.compose_project;
        if (!project) continue;
        if (!groups.has(project)) groups.set(project, []);
        groups.get(project).push(entry);
      }
      const visible = new Set(rows);
      for (const project of [...groups.keys()].sort()) {
        const members = groups.get(project);
        const shown = members.filter((entry) => visible.has(entry));
        if (shown.length) drawComposeGroup(list, project, members, shown, selecting);
      }
      for (const entry of rows) {
        if (!entry.container.compose_project) standalone.append(dockerTableRow(entry, false));
      }
    } else {
      for (const entry of rows) list.append(dockerTableRow(entry, false));
    }
  }

  function dockerTableRow(entry, compose, selection) {
    const {eligible, serviceCounts, refreshSelection} = selection || {};
    const selecting = Boolean(selection?.enabled);
    const container = entry.container;
    const row = element("tr", "");
    if (selecting) {
      const cell = element("td", "");
      if (eligible.has(container.id)) {
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.setAttribute("aria-label", "Select " + container.compose_service);
        checkbox.checked = selectedCompose.has(container.id);
        checkbox.disabled = busy;
        checkbox.addEventListener("change", () => {
          if (checkbox.checked) selectedCompose.add(container.id);
          else selectedCompose.delete(container.id);
          refreshSelection();
        });
        cell.append(checkbox);
      }
      row.append(cell);
    }
    const health = noDockerHealthcheck(container.health) ? (container.state === "running" ? "No Docker health check" : "") : container.health;
    const name = element("td", compose ? container.compose_service : container.name);
    if (compose) name.append(element("small", container.name));
    const image = element("td", "");
    image.append(element("div", container.image_reference));
    const status = element("td", "");
    const action = element("td", "");
    const finding = dockerChecks?.[container.id];
    const available = finding?.status === "available";
    const candidate = available ? finding.check?.tags?.candidate_tag || finding.check?.comparison?.registry_reference : "";
    if (finding) {
      const labels = {
        available: "Update available", current: "Up to date", partial: "Tracked image up to date · tag search incomplete",
        pinned: "Pinned image", failed: "Check failed", unverified: "Image change could not be verified",
        local: "Local image · no registry tag", untracked: "No supported registry reference", timed_out: "Check timed out",
      };
      status.append(element(available ? "strong" : "span", labels[finding.status]));
    } else {
      status.append(element("span", entry.suggested ? "Unchecked" : "No registry reference"));
    }
    status.append(element("small", [container.state, health].filter(Boolean).join(" · ")));
    const readiness = finding?.check?.readiness;
    if (readiness?.state === "ready") {
      status.append(element("small", noDockerHealthcheck(container.health)
        ? "Runtime and digest verification" : "Docker health check and digest verification"));
    } else if (readiness?.state === "blocked") {
      status.append(element("small", "Blocked · " + readiness.detail));
    } else if (available && !dockerReadyForUpdate(container)) {
      status.append(element("small", container.state !== "running" ? "Start the container before updating." : "Configured health check has not passed."));
    } else if (available && selecting && serviceCounts.get(container.compose_service) > 1) {
      status.append(element("small", "Scaled service · needs individual review."));
    }
    if (finding?.error) status.append(element("small", finding.error));
    const button = element("button", readiness?.state === "blocked" ? "Check again" : available ? "Review update" : finding?.check ? "View result"
      : finding?.issuer ? "Set issuer" : finding ? "Retry check" : "Check for updates");
    button.type = "button";
    button.className = "secondary";
    button.disabled = busy || !entry.suggested;
    button.addEventListener("click", () => {
      selectDockerContainer(entry);
      if (readiness?.state === "blocked") {
        dockerIssuer = finding.tokenOrigin || "";
        checkDockerUpdate();
      } else if (finding?.check) {
        dockerIssuer = finding.tokenOrigin || "";
        form("docker-compare-form").namedItem("token-origin").value = dockerIssuer;
        if (finding.check.tags) showDockerTags(finding.check);
        else if (finding.check.comparison) showDockerComparison(finding.check);
        if (available && dockerInventory.agent && !$("approve-agent-image-update").hidden) {
          reviewAgentImage();
        } else {
          $("docker-comparison").focus();
        }
      } else if (finding?.issuer) {
        showDockerIssuerHint(finding.error);
        $("docker-comparison").focus();
      } else {
        checkDockerUpdate();
      }
    });
    if (entry.suggested) action.append(button);
    row.append(name, image, element("td", candidate || "—"), status, action);
    return row;
  }

  $("docker-container-filter").addEventListener("change", drawDockerInventory);
  $("docker-search").addEventListener("input", drawDockerInventory);

  function noDockerHealthcheck(health) {
    return !health || health === "none";
  }

  function dockerReadyForUpdate(container) {
    return container.state === "running" && (container.health === "healthy" || noDockerHealthcheck(container.health));
  }

  function imageVerification(observation) {
    return noDockerHealthcheck(observation.health)
      ? "Approved image is running. No Docker health check configured."
      : "Approved image is running and its Docker health check passed.";
  }

  function composeStackCandidates(members, counts) {
    const eligible = new Map();
    if (!dockerInventory.agent || members.some((entry) => entry.previous_compose_path)) return eligible;
    for (const {container} of members) {
      const finding = dockerChecks?.[container.id];
      const image = finding?.check?.tags?.pinned_image || finding?.check?.digest_image;
      if (container.compose_service && counts.get(container.compose_service) === 1 && dockerReadyForUpdate(container) && finding?.status === "available" && finding.check?.readiness?.state === "ready" && image) {
        eligible.set(container.id, {container: container.id, service: container.compose_service, image, token_origin: finding.tokenOrigin || ""});
      }
    }
    return eligible;
  }

  function drawComposeGroup(list, project, members, shown, selecting) {
    const serviceCounts = new Map();
    for (const {container} of members) {
      serviceCounts.set(container.compose_service, (serviceCounts.get(container.compose_service) || 0) + 1);
    }
    const eligible = composeStackCandidates(members, serviceCounts);
    for (const {container} of members) {
      if (!eligible.has(container.id)) selectedCompose.delete(container.id);
    }

    const group = element("tr", "");
    const heading = element("th", "");
    heading.colSpan = selecting ? 6 : 5;
    heading.className = "compose-group";
    heading.append(element("h3", project));
    const directories = [...new Set(members.map((entry) => entry.compose_directory).filter(Boolean))];
    if (directories.length) heading.append(element("p", directories.join(" · "), "muted"));
    const moved = members.find((entry) => entry.previous_compose_path);
    const actions = element("div", "", "action-row");
    if (moved) {
      const {compose_directory, compose_files} = moved;
      const sameFiles = compose_directory && compose_files?.length && members.every((entry) =>
        entry.compose_directory === compose_directory && entry.compose_files?.join(",") === compose_files.join(","));
      heading.append(element("p", sameFiles
        ? "Review the project files at the new location before updating."
        : "The containers report different project files.", "muted"));
      if (sameFiles && selecting) {
        const register = element("button", "Review project location", "secondary");
        register.disabled = busy;
        register.addEventListener("click", () => ask("compose-register", {
          host_id: host.id, registration: host.registration || undefined, project,
          directory: compose_directory, files: compose_files, replace: true,
        }, undefined, "Update Compose project location",
        "Verify " + compose_directory + " on " + host.id + " and save its file fingerprints.", false, [host.id]));
        actions.append(register);
      }
    }

    const selectAll = document.createElement("input");
    selectAll.type = "checkbox";
    const label = element("label", "");
    label.append(selectAll, " Select all updatable");
    const summary = element("span", "", "muted");
    summary.setAttribute("role", "status");
    const reviewButton = element("button", "Review stack update", "primary");
    const checkboxes = new Map();
    reviewButton.addEventListener("click", () => reviewComposeStack(project, eligible));
    const refreshSelection = () => {
      const count = [...eligible.keys()].filter((id) => selectedCompose.has(id)).length;
      selectAll.checked = count > 0 && count === eligible.size;
      selectAll.indeterminate = count > 0 && count < eligible.size;
      selectAll.disabled = busy || !eligible.size || eligible.size > maxComposeServices;
      reviewButton.disabled = busy || count === 0 || count > maxComposeServices;
      summary.textContent = count + " selected · " + eligible.size + " updatable" +
        (eligible.size > maxComposeServices ? " · Select up to 16 services." : "");
    };
    selectAll.addEventListener("change", () => {
      for (const id of eligible.keys()) {
        if (selectAll.checked) selectedCompose.add(id);
        else selectedCompose.delete(id);
        const checkbox = checkboxes.get(id);
        if (checkbox) checkbox.checked = selectAll.checked;
      }
      refreshSelection();
    });
    if (selecting && !moved) {
      actions.append(label, summary, reviewButton);
      refreshSelection();
    }
    if (actions.children.length) heading.append(actions);
    const activity = composeStackProgress || composeStackResult;
    if (sameRoute(activity?.target, host) && activity.project === project) {
      const status = element("p", "", "muted");
      status.setAttribute("role", "status");
      const labels = {pending: "Pending", checking: "Checking", ready: "Ready", applying: "Updating and verifying",
        blocked: "Blocked", verified: "Verified", rolled_back: "Rolled back", unknown: "Unresolved"};
      const serviceStatus = activity.services.map((service) => (service.service || service.container) + ": " +
        (describeImageStage(service.stage) || labels[service.state] || service.state));
      status.textContent = serviceStatus.join(" · ");
      heading.append(status);
    }
    group.append(heading);
    list.append(group);
    for (const entry of shown) {
      const row = dockerTableRow(entry, true, {enabled: selecting, eligible, serviceCounts, refreshSelection});
      checkboxes.set(entry.container.id, row.querySelector('input[type="checkbox"]'));
      list.append(row);
    }
  }

  function reviewComposeStack(project, eligible) {
    if (!host || busy || kind() !== "compose" || !sameRoute(dockerInventory?.target, host)) return;
    const reviewed = [...eligible.values()].filter(({container}) => selectedCompose.has(container));
    if (!reviewed.length || reviewed.length > maxComposeServices) return;
    const services = reviewed.map(({container, image, token_origin}) => ({container, image, token_origin}));
    ask("agent-compose-stack-update", {target: targetOf(host), project, services}, undefined, "Approve stack update",
      "Update the selected services in " + project + " on " + host.id + " in the order shown. Verify each service before proceeding. Image rollback can restore the previous image. Mounted data and database migrations require their own backup and recovery.",
      false, [host.id]);
    $("confirmation-compose-services").replaceChildren(...reviewed.map(({container, service, image}) => {
      const member = dockerInventory.images.find((entry) => entry.container.id === container);
      const verification = noDockerHealthcheck(member?.container.health)
        ? " · Runtime and digest verification" : " · Docker health check and digest verification";
      return element("li", service + " → " + image + verification);
    }));
    show("confirmation-compose-services", true);
  }

  function selectDockerContainer(entry) {
    const {container} = entry;
    const sameContainer = dockerSelection?.container.id === container.id;
    dockerSelection = entry;
    clearDockerComparison();
    clearDockerReview();
    const fields = form("docker-compare-form");
    fields.namedItem("image").value = entry.suggested || "";
    if (!sameContainer) {
      fields.namedItem("token-origin").value = "";
      $("docker-advanced").open = false;
      dockerIssuer = "";
    }
    setText("docker-compare-target", (container.compose_project
      ? container.compose_project + " / " + container.compose_service : container.name) + " · " + host.id);
    show("docker-advanced", true);
  }

  function drawDockerAccess() {
    $("review-docker-access").disabled = busy || !host;
    const active = sameRoute(dockerAccess?.target, host);
    show("docker-access-panel", Boolean(active || dockerAccessNeeded));
    show("review-docker-access", dockerAccessNeeded && (!active || Boolean(dockerAccess.reference)));
    if (!active) {
      setText("docker-access-status", "The registered SSH user needs access to Docker on this server.");
      return;
    }
    const descriptions = {
      eligible: "This account can be added to the docker group.",
      verified: "Docker access verified without sudo in a fresh SSH session.",
      already_accessible: "Docker is already accessible without sudo.",
      blocked: "The account is already in the docker group, but Docker access is blocked.",
      no_client: "The Docker CLI is unavailable on the target.",
      daemon_unavailable: "The Docker daemon is unavailable.",
    };
    setText("docker-access-status", dockerAccess.user + " on " + host.id + " · " + descriptions[dockerAccess.state]);
  }

  $("review-docker-access").addEventListener("click", async () => {
    if (!host || busy) return;
    dockerAccess = undefined;
    await run("docker-access-review", {target: targetOf(host)}, [host.id]);
    if (busy || !dockerAccess?.reference || !sameRoute(dockerAccess.target, host)) return;
    if (Date.now() >= new Date(dockerAccess.expires_at).getTime()) {
      dockerAccess = undefined;
      drawDockerAccess();
      message("This review expired. Check Docker access again.");
      return;
    }
    const {target, user, reference} = dockerAccess;
    const route = target.destination + (target.bastion ? " via " + target.bastion : "");
    ask("docker-access-grant", {reference}, reference, "Grant Docker access",
      "Add " + user + " on " + target.host_id + " (" + route + ") to the docker group. This gives the account root-equivalent privileges.",
      false, [target.host_id]);
  });

  function showDockerComparison(result) {
    if (!sameRoute(result.target, host)) return;
    const compared = result.comparison;
    const platform = [compared.registry.platform.os, compared.registry.platform.architecture, compared.registry.platform.variant].filter(Boolean).join("/");
    const notices = {
      match: "The tracked registry image matches the container image.",
      different: "The registry has a different image for this platform.",
      unknown: compared.config_comparison === "match"
        ? "The image configuration matches. The current manifest digest could not be verified."
        : "The image configuration differs. The current manifest digest could not be verified.",
    };
    const tagSearch = {
      checked: " No newer compatible tag was found.",
      limited: " The search for newer tags reached its limit.",
      unavailable: " The registry did not provide a list of newer tags.",
    };
    const pinned = compared.registry_reference.includes("@sha256:")
      ? " This reference is pinned. Use the advanced check to compare another tag." : "";
    setText("docker-comparison-status", platform + " · " + notices[compared.manifest_comparison] + (tagSearch[result.tag_search] || "") + pinned);
    showDockerCandidateEvidence(compared.configured_image, compared.registry_reference, compared.registry.platform, result.digest_image);
    show("docker-comparison", true);
    const selected = dockerSelection?.container.id === compared.container_id;
    const changed = compared.manifest_comparison === "different" && compared.config_comparison === "different";
    if (selected && changed && (!dockerInventory?.agent || result.tracked)) {
      recordDockerCandidate(result.target, compared.container_id, result.digest_image, compared.registry_reference, result.readiness);
    }
  }

  function recordDockerCandidate(target, container, image, tracking, readiness) {
    if (!sameRoute(target, host) || dockerSelection?.container.id !== container) return;
    dockerCandidate = {target, container, image, tracking, token_origin: dockerIssuer, readiness};
    const row = dockerSelection.container;
    const ready = dockerReadyForUpdate(row);
    show("approve-agent-image-update", Boolean(dockerInventory?.agent && ready));
    setText("approve-agent-image-update", readiness?.state === "blocked" ? "Check requirements again" : row.compose_project ? "Review Compose service update" : "Review container update");
    show("docker-to-compose", !dockerInventory?.agent && Boolean(dockerSelection.compose_registered && row.compose_project));
    show("prepare-docker-rollout", !dockerInventory?.agent && !row.compose_project && ready);
    const prerequisite = readiness?.state === "blocked" ? readiness.detail : row.state !== "running" ? "Start the container before updating it."
      : !ready ? "Wait for the configured Docker health check to pass before updating."
        : row.compose_project && !dockerInventory?.agent && !dockerSelection.compose_registered
          ? "Register the Compose project before creating a plan." : "";
    setText("docker-plan-prerequisite", prerequisite);
    show("docker-plan-prerequisite", Boolean(prerequisite));
  }

  function showDockerTags(result) {
    if (!sameRoute(result.target, host) || dockerSelection?.container.id !== result.tags.container_id) return;
    const tags = result.tags;
    const suffix = tags.limited ? " The search reached its registry or platform limit." : "";
    setText("docker-comparison-status", tags.candidate_tag
      ? "Newer compatible tag: " + tags.candidate_tag + "." + suffix
      : "No newer compatible tag was found." + suffix);
    showDockerCandidateEvidence(tags.current_image, tags.candidate_tag, tags.candidate?.platform, tags.pinned_image);
    show("docker-comparison", true);
    if (tags.pinned_image && (!dockerInventory?.agent || result.tracked)) {
      recordDockerCandidate(result.target, tags.container_id, tags.pinned_image, tags.candidate_tag, result.readiness);
    }
  }

  function showDockerCandidateEvidence(running, tag, platform, image) {
    if (!image || !platform) return;
    setText("docker-running-image", running);
    setText("docker-candidate-tag", tag);
    setText("docker-candidate-platform", [platform.os, platform.architecture, platform.variant].filter(Boolean).join("/"));
    setText("docker-candidate-digest", image);
    show("docker-candidate-evidence", true);
  }

  function showDockerIssuerHint(error) {
    clearDockerComparison();
    setText("docker-comparison-status", error + ". If you trust that issuer, enter its HTTPS origin under registry authentication and retry the tracked image check.");
    show("docker-comparison", true);
    $("docker-advanced").open = true;
  }

  async function reviewAgentImage() {
    if (busy || !dockerCandidate || !sameRoute(dockerCandidate.target, host)) return;
    const candidate = dockerCandidate;
    const {target, container, image, token_origin} = candidate;
    const row = dockerSelection.container;
    const workload = row.compose_project ? row.compose_project + " / " + row.compose_service : row.name;
    if (candidate.readiness?.state !== "ready") {
      setText("docker-plan-prerequisite", "Checking update requirements…");
      show("docker-plan-prerequisite", true);
      const check = await run("agent-image-readiness", {target, container}, [host.id]);
      if (candidate !== dockerCandidate || !sameRoute(target, host) || check?.result?.state !== "ready" || check.error) return;
      candidate.readiness = check.result;
      show("docker-plan-prerequisite", false);
    }
    ask("agent-image-update", {target, container, image, token_origin}, undefined, "Approve image update",
      "Replace " + workload + " on " + host.id + " with " + image + ". Verify the running image and any configured Docker health check.",
      false, [host.id]);
  }

  $("approve-agent-image-update").addEventListener("click", reviewAgentImage);

  function checkDockerUpdate() {
    run("docker-check-update", {
      target: targetOf(host), container: dockerSelection.container.id, token_origin: dockerIssuer,
    }, [host.id]);
  }

  $("find-docker-tags").addEventListener("click", () => {
    if (busy || !host || !dockerSelection || !sameRoute(dockerInventory?.target, host)) return;
    const fields = form("docker-compare-form");
    if (!fields.namedItem("token-origin").reportValidity()) return;
    clearDockerComparison();
    dockerIssuer = value(fields, "token-origin");
    checkDockerUpdate();
  });

  $("prepare-docker-rollout").addEventListener("click", () => {
    if (busy || !dockerCandidate || !sameRoute(dockerCandidate.target, host)) return;
    run("docker-plan", dockerCandidate, [host.id]);
  });

  function drawDockerRecord(record) {
    dockerRecord = record;
    const plan = record.plan;
    const expires = new Date(plan.expires_at);
    review("docker-rollout-review", [
      ["Reference", record.digest],
      ["Server", plan.target.host_id + " · " + plan.target.destination],
      ["Container", plan.baseline.name],
      ["Current image", plan.baseline.image],
      ["Candidate", plan.candidate_image],
      ["Docker networks", plan.baseline.networks || "Default bridge (legacy plan)"],
      ["State", labelState(record.state)],
      ["Expires", expires.toLocaleString()],
      ["Observed health", record.observation?.health],
      ["Retained original", record.state === "verified" || record.state === "unknown" ? "suo-previous-" + record.digest : ""],
    ], record);
    const unexpired = expires.getTime() > Date.now();
    show("docker-rollout-actions", true);
    show("approve-docker-rollout", record.state === "draft" && unexpired);
    show("start-docker-rollout", record.state === "approved" && unexpired);
    show("reconcile-docker-rollout", ["dispatching", "unknown"].includes(record.state));
  }

  function labelState(state) {
    return state === "original_active" ? "Original active" : state[0].toUpperCase() + state.slice(1);
  }

  $("approve-docker-rollout").addEventListener("click", () => {
    if (!dockerRecord) return;
    const {digest, plan} = dockerRecord;
    ask("docker-approve", {id: digest}, digest, "Approve Docker plan",
      "Approve the exact replacement and configuration for " + plan.baseline.name + " on " + plan.target.host_id + ".",
      false, [plan.target.host_id]);
  });
  $("start-docker-rollout").addEventListener("click", () => {
    if (!dockerRecord) return;
    const {digest, plan} = dockerRecord;
    ask("docker-start", {id: digest}, digest, "Replace container",
      "Stop " + plan.baseline.name + ", retain the original container and verify the running image and any configured Docker health check.",
      false, [plan.target.host_id]);
  });
  $("reconcile-docker-rollout").addEventListener("click", () => {
    if (dockerRecord) run("docker-reconcile", {id: dockerRecord.digest}, [dockerRecord.plan.target.host_id]);
  });
  async function loadDockerHistory(selected) {
    const records = await request("/api/maintenance/docker-history");
    if (host !== selected) return;
    const entries = records.filter((record) => sameRoute(record.plan.target, selected));
    const list = $("docker-history");
    list.replaceChildren();
    show("docker-history-panel", entries.length > 0);
    setText("docker-history-summary", "Docker rollout history (" + entries.length + ")");
    for (const entry of entries) {
      const row = element("li", "");
      const button = element("button", entry.plan.baseline.name + " · " + labelState(entry.state) + " · " + entry.digest.slice(0, 12));
      button.type = "button";
      button.className = "secondary";
      button.addEventListener("click", () => {
        historyDialog.close();
        selectWorkflow("docker");
        drawDockerRecord(entry);
      });
      row.append(button);
      list.append(row);
    }
  }

  $("list-docker-images").addEventListener("click", () => {
    if (!host || busy) return;
    dockerSelection = undefined;
    dockerInventory = undefined;
    dockerChecks = undefined;
    dockerAccessNeeded = false;
    dockerAccess = undefined;
    $("docker-container-filter").value = "all";
    clearDockerComparison();
    clearDockerReview();
    run("docker-inventory", {target: targetOf(host)}, [host.id]);
  });

  function checkContainerUpdates(composeOnly = false) {
    if (!host || busy) return;
    dockerChecks = undefined;
    dockerSelection = undefined;
    dockerAccessNeeded = false;
    clearDockerComparison();
    clearDockerReview();
    const compose = kind() === "compose";
    if (compose) composeScanAttempted = true;
    run("docker-check-all", {target: targetOf(host), ...(composeOnly ? {compose_only: true} : {})}, [host.id]);
  }

  $("check-all-docker-images").addEventListener("click", () => checkContainerUpdates());

  submit("docker-compare-form", (fields) => {
    if (!host || !dockerSelection || !sameRoute(dockerInventory.target, host)) return;
    clearDockerComparison();
    dockerIssuer = value(fields, "token-origin");
    run("docker-compare", {
      target: targetOf(host), container: dockerSelection.container.id,
      image: value(fields, "image"), token_origin: dockerIssuer,
    }, [host.id]);
  });

  $("docker-to-compose").addEventListener("click", async () => {
    if (busy || !dockerCandidate || !sameRoute(dockerCandidate.target, host)) return;
    const {target, container, image} = dockerCandidate;
    const project = dockerSelection.container.compose_project;
    selectWorkflow("compose", "plans");
    try {
      await loadProjects();
      if (kind() !== "compose" || !sameRoute(target, host)) return;
      const fields = form("compose-plan-form");
      fields.namedItem("project").value = project;
      fields.namedItem("container").value = container;
      fields.namedItem("image").value = image;
      fields.namedItem("image").focus();
    } catch (error) {
      message(error.message);
    }
  });

  $("apt-updates-filter").addEventListener("input", drawAPTUpdates);
  $("list-apt-updates").addEventListener("click", () => {
    if (!host || busy) return;
    updates = undefined;
    $("apt-updates-filter").value = "";
    run("apt-list-updates", {target: targetOf(host)}, [host.id]);
  });
  $("recheck-apt-fix").addEventListener("click", checkFix);
  $("clear-apt-fix").addEventListener("click", clearFix);
  planFields().namedItem("security-only").addEventListener("change", checkFix);


  function message(text) {
    setText("maintenance-status", text);
    show("maintenance-status", Boolean(text));
  }

  function drawHelperSetup() {
    const active = sameRoute(helperSetup?.target, host);
    const enrolled = active && helperSetup.installer && helperSetup.trust_key;
    show("apt-helper-next-step", Boolean(active));
    show("apt-helper-enroll-link", Boolean(active && !enrolled));
    show("apt-helper-policy-link", Boolean(active && enrolled && !helperSetup.policy));
    show("apt-helper-evidence", Boolean(active));
    show("apt-helper-install-options", Boolean(active));
    if (!active) return;
    const steps = [];
    if (!enrolled) steps.push("Confirm enrollment with the target administrator. If this is a new server, enroll the installer and signing key and authorize the installer in sudo once.");
    else if (!helperSetup.helper) steps.push("Upload a signed helper bundle below.");
    if (enrolled && !helperSetup.policy) steps.push("Before a rollout, ask the administrator to configure the rollout policy and its scoped sudo rule.");
    if (!steps.length) steps.push("Setup files are visible. Each rollout still needs a matching policy entry and sudo authorization.");
    setText("apt-helper-next-step", host.id + " · " + steps.join(" "));
    review("apt-helper-setup", [
      ["SSH route", helperSetup.target.destination],
      ["Installer", helperSetup.installer ? "Executable" : "Missing or inaccessible"],
      ["Enrolled signing key", helperSetup.trust_key ? "Present" : "Missing or inaccessible"],
      ["APT helper", helperSetup.helper ? "Executable" : "Missing or inaccessible"],
      ["Rollout policy file", helperSetup.policy ? "Present" : "Missing or inaccessible"],
      ["Last setup check", new Date(helperSetup.observed_at).toLocaleString()],
    ], helperSetup);
  }

  function drawHostAgent() {
    const build = agentStatus?.build;
    const checking = agentCheck?.host === host && Boolean(host);
    const [indicator, status] = checking ? ["checking", "Checking installed agent…"] : {
      current: ["current", "Up to date with this client"],
      older: ["update", "Older agent · update available"],
      different: ["update", "Different build · update available"],
      unverified: ["unverified", "Installed build could not be verified"],
      not_installed: ["not-installed", "Agent not enrolled in this inventory"],
    }[build] || (agentReady ? ["unchecked", "Enrolled · build not checked"] : ["not-installed", "Agent not enrolled in this inventory"]);
    show("open-host-agent", Boolean(host));
    $("open-host-agent").disabled = busy || !host;
    $("open-host-agent").title = status;
    $("host-agent-indicator").dataset.status = indicator;
    setText("host-agent-button-description", status);
    $("open-update-history").disabled = busy || !host;
    show("install-host-agent", Boolean(host));
    show("reenroll-host-agent", Boolean(host?.registration && !agentReady));
    setText("install-host-agent", agentReady ? "Update agent" : "Install agent");
    show("agent-latest", Boolean(host) && agentReady);
    show("agent-apt-upgrade", agentReady);
    show("agent-apt-refresh", agentReady);
    $("check-host-agent").disabled = busy || !host || checking;
    $("install-host-agent").disabled = busy || !host || checking;
    $("reenroll-host-agent").disabled = busy || !host?.registration;
    drawAPTSelection();
    $("agent-apt-refresh").disabled = busy || !agentReady;
    $("agent-latest").disabled = busy || !agentReady;
    setText("host-agent-status", host ? host.id + " · " + status +
      (!checking && agentStatus?.detail ? ". " + agentStatus.detail : "") : "");
  }

  async function checkHostAgent(manual = false) {
    if (!host || busy || agentCheck?.host === host || (!manual && (!agentReady || agentStatus))) return;
    const check = {host};
    agentCheck = check;
    drawHostAgent();
    try {
      const result = await request("/api/maintenance/agent-state", {target: targetOf(check.host)}, [check.host.id]);
      if (agentCheck !== check || host !== check.host) return;
      agentStatus = {build: result.build || result.state, detail: result.detail};
      if (result.state === "ready") agentReady = true;
    } catch (error) {
      if (agentCheck === check && host === check.host) agentStatus = {build: "unverified", detail: error.message};
    } finally {
      if (agentCheck === check) {
        agentCheck = undefined;
        drawHostAgent();
      }
    }
  }

  $("open-host-agent").addEventListener("click", () => {
    if (host && !busy) {
      hostAgentDialog.showModal();
      if (!agentStatus && agentReady) checkHostAgent();
    }
  });
  $("check-host-agent").addEventListener("click", () => checkHostAgent(true));

  function startAgentAction(action, fields, title, effect) {
    if (!host || busy) return;
    const input = {target: targetOf(host), ...fields};
    if (action !== "agent-install") {
      run(action, input, [host.id]);
    } else {
      ask(action, input, undefined, title, effect, false, [host.id]);
    }
  }

  $("install-host-agent").addEventListener("click", () => {
    if (!host || busy) return;
    hostAgentDialog.close();
    const route = host.id + " (" + host.destination + ")";
    const effect = host.destination.startsWith("root@")
      ? "Use the existing root SSH login on " + route + " to install the current agent and enroll its fixed update command."
      : "Use administrator sudo on " + route + " to install the current agent and authorize its fixed update command.";
    startAgentAction("agent-install", {}, agentReady ? "Update host agent" : "Install host agent",
      effect + " On APT hosts, this also installs jq from the configured repositories if it is missing.");
  });
  $("reenroll-host-agent").addEventListener("click", () => {
    if (!host?.registration || busy) return;
    hostAgentDialog.close();
    const route = host.destination + (host.bastion ? " via " + host.bastion : "");
    ask("agent-reenroll", {target: targetOf(host)}, host.id, "Re-enroll existing agent",
      "Replace the existing agent controller key on " + route + " for the same SSH account. The previous controller key will stop working.",
      false, [host.id]);
  });
  $("agent-apt-upgrade").addEventListener("click", () => {
    if (!host) return;
    if (matchesRequiredAPTSelection()) return reviewRequiredAPT();
    const selected = aptSelection().map(({package: name, architecture, candidate}) => ({
      package: name, architecture, candidate,
    }));
    if (!selected.length) return;
    if ($("apt-override-phasing").checked) {
      ask("agent-apt-upgrade-selected", {target: targetOf(host), selected}, undefined,
        "Approve phased update override", "Install the selected versions on " + host.id + " (" + host.destination +
        ") even if APT is still phasing them in. Phasing limits exposure to regressions.", false, [host.id]);
      return;
    }
    ask("agent-apt-upgrade-selected", {target: targetOf(host), selected}, undefined, "Review selected updates",
      "Install the selected package versions on " + host.id + " and verify the result. Review any additional changes APT requires before proceeding.",
      false, [host.id], selected.map(describeAPTSelection));
  });
  $("agent-apt-refresh").addEventListener("click", () => {
    if (!host) return;
    startAgentAction("agent-apt-refresh", {}, "Refresh package lists",
      "Refresh the configured APT sources on " + host.id + ".");
  });
  $("agent-latest").addEventListener("click", async () => {
    if (!host || busy) return;
    const selected = host;
    hostAgentDialog.close();
    const job = await run("agent-latest", {target: targetOf(host)}, [host.id]);
    if (job?.result && !job.error && host === selected && !$("maintenance-page").hidden && !hostAgentDialog.open) {
      hostAgentDialog.showModal();
    }
  });

  function drawAgentResult(result) {
    if (!sameRoute(result.target, host)) return;
    const receipt = result.receipt?.result || result.receipt;
    const evidence = receipt?.data || receipt;
    const summary = {
      refreshed: "Package lists refreshed.",
      current: "Already up to date.",
      verified: "Update verified.",
      rolled_back: "The replacement failed its health check. The previous Compose image is running.",
      packages_verified_with_new_failed_services: "Package versions verified. One or more systemd units are newly failed.",
      running: "The agent is still working on this update.",
      complete: "Agent response received.",
    };
    const state = evidence?.state || receipt?.state || result.state;
    if (result.state === "ready") {
      if (result.build) {
        agentCheck = undefined;
        agentStatus = {build: result.build, detail: result.detail};
      }
      agentReady = true;
      drawHostAgent();
      showUpdateView("packages");
    }
    const observation = evidence?.observation;
    review(result.workload ? "docker-agent-receipt" : "agent-result", [
      ["Server", result.target.host_id],
      ["Workload", result.workload],
      ["Approved image", result.image],
      ["Result", receipt?.detail || result.detail || summary[state] || (result.state === "ready" ? "Agent installed and authenticated." : state)],
      ["Observed health", observation?.health],
      ["Observed image", observation?.image || observation?.config],
      ["Verified at", result.finished_at && state === "verified" ? new Date(result.finished_at).toLocaleString() : ""],
      ["Packages verified", evidence?.packages?.length],
      ["Service check", evidence?.service_check?.replaceAll("_", " ")],
    ], result);
  }

  function setBusy(value) {
    busy = value;
    for (const control of $("maintenance-page").querySelectorAll("button, select")) {
      control.disabled = value && control.id !== "reload-rollouts";
    }
    drawVendor();
    drawFix();
    drawAPTUpdates();
    drawDockerInventory();
    drawDockerAccess();
    $("check-apt-helper").disabled = value || !host;
    drawHelperSetup();
    drawHostAgent();
  }

  function sameRoute(observation, entry) {
    return entry && observation && observation.host_id === entry.id &&
      (observation.registration || "") === (entry.registration || "") &&
      observation.destination === entry.destination && (observation.bastion || "") === (entry.bastion || "");
  }

  function drawVendor() {
    const description = detected
      ? [detected.distribution, detected.version, detected.codename].filter(Boolean).join(" ") +
        (detected.supported ? " · Detected over SSH" : " · No supported APT vendor feed")
      : detectionError || (detecting ? "Detecting distribution over SSH…" :
        host ? "Detect the distribution on " + host.id + "." : "Select a server in Inventory.");
    setText("detected-vendor-release", description);
    $("detect-release").disabled = busy || detecting || !host;
    $("refresh-vendor").disabled = busy || detecting || !detected?.supported;
    show("view-vendor-assessment", Boolean(vendorAssessment));
  }

  function detectIfNeeded() {
    if ($("maintenance-page").hidden || !host || busy) return;
    if (kind() === "compose" && !composeScanAttempted && !$("docker-workflow").hidden) {
      checkContainerUpdates(true);
    }
    if (kind() === "vendor" && !detectionAttempted) {
      detectRelease();
    }
  }

  async function detectRelease() {
    if (!host || busy || detecting) return;
    const selected = host;
    detected = undefined;
    detectionError = "";
    detecting = true;
    detectionAttempted = true;
    drawVendor();
    try {
      const result = await request("/api/maintenance/vendor-detect", {host_id: selected.id});
      if (sameRoute(result, host)) detected = result;
    } catch (error) {
      if (selected === host) detectionError = error.message;
    } finally {
      detecting = false;
      drawVendor();
      detectIfNeeded();
    }
  }

  function element(tag, value, className) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    node.textContent = value;
    return node;
  }

  function details(result) {
    const block = document.createElement("details");
    block.append(element("summary", "Full evidence"), element("pre", JSON.stringify(result, null, 2)));
    return block;
  }

  function review(id, fields, result, list) {
    const panel = $(id);
    panel.className = "review";
    const rows = document.createElement("dl");
    for (const [name, datum] of fields) {
      if (datum === undefined || datum === "") continue;
      const row = document.createElement("div");
      row.append(element("dt", name), element("dd", datum));
      rows.append(row);
    }
    panel.replaceChildren(rows);
    if (list) panel.append(list);
    panel.append(details(result));
    show(id, true);
  }

  function renderPlan(record) {
    reviewedPlan = record;
    form("open-plan-form").namedItem("id").value = record.digest;
    const plan = record.plan;
    const packageUpdate = plan.package;
    const compose = plan.evidence;
    const target = plan.target || compose.target;
    const installed = packageUpdate?.installed || compose?.previous_image;
    const candidate = packageUpdate?.candidate || compose?.candidate_image;
    const expires = new Date(plan.expires_at);
    const unexpired = expires.getTime() > Date.now();
    const executable = Boolean(plan.execution || compose?.model_sha256);
    review("plan-review", [
      ["Reference", record.digest],
      ["Host", target.host_id + " · " + target.destination + (target.bastion ? " via " + target.bastion : "")],
      ["Package / service", packageUpdate?.selector || (compose && compose.registered_project.project + "/" + compose.service)],
      ["Installed / previous", installed],
      ["Candidate", candidate],
      ["Advisory fix", plan.fix && plan.fix.advisory + " · " + plan.fix.fixed_version + " (" + plan.fix.version_basis + ")"],
      ["Approval", record.approval ? "Approved by UID " + record.approval.operator_uid : "Awaiting approval"],
      ["Expires", expires.toLocaleString()],
      ["Execution", executable ? "Execution evidence recorded" : "Simulation only"],
      ["Artifact SHA-256", plan.execution?.artifact_sha256],
      ["Service check", plan.execution?.service],
    ], record);
    show("plan-actions", true);
    show("apt-plan-rollout-requirements", kind() === "apt" && !executable);
    setText("apt-plan-rollout-requirements", record.planning_note ||
      "To roll out this update, create a plan with a verified host key, staged artifact SHA-256 and systemd service. The target needs the APT helper and scoped sudo authorization.");
    show("approve-plan", unexpired && !record.approval && (kind() !== "apt" || executable));
    show("use-apt-plan", kind() === "apt" && Boolean(record.approval) && unexpired && executable);
    show("preview-single-apt", kind() === "apt" && Boolean(record.approval) && unexpired && executable);
    show("deploy-compose", kind() === "compose" && Boolean(record.approval) && unexpired && executable);
  }

  function renderPreview(preview) {
    aptPreview = preview;
    const ordered = document.createElement("ol");
    preview.plans.forEach((entry, index) => {
      const plan = entry.plan;
      ordered.append(element("li", (index === 0 ? "Canary · " : "Follower · ") + plan.target.host_id +
        " · " + plan.package.selector + " · " + plan.package.installed + " → " + plan.package.candidate));
    });
    review("rollout-preview", [["Rollout reference", preview.id]], preview, ordered);
    show("deploy-apt", true);
  }

  function renderRollout(job) {
    reviewedRollout = job;
    const id = job.id || job.plan_digest;
    form("open-rollout-form").namedItem("id").value = id;
    const targets = document.createElement("ul");
    for (const target of job.hosts || []) {
      targets.append(element("li", (target.canary ? "Canary · " : "") + target.host_id + " · " + target.state));
    }
    review("rollout-review", [
      ["Rollout reference", id],
      ["Host", job.target?.host_id],
      ["Service", job.service],
      ["Status", job.state || (job.hosts || []).map((target) => target.state).join(" · ")],
    ], job, job.hosts ? targets : undefined);
    const states = (job.hosts || []).map((target) => target.state);
    const apt = kind() === "apt";
    show("rollout-actions", true);
    show("reconcile-rollout", apt
      ? states.some((state) => ["unknown", "dispatching"].includes(state))
      : ["unknown", "dispatching", "unhealthy"].includes(job.state));
    show("continue-rollout", apt && states.includes("pending") && states.every((state) => ["verified", "pending"].includes(state)));
    show("rollback-compose", !apt && (job.operation === "apply" && ["verified", "unhealthy"].includes(job.state) ||
      job.operation === "rollback" && job.state === "unchanged"));
  }

  function drawProjects() {
    const select = $("compose-project");
    const current = select.value;
    const entries = projects.filter((entry) => entry.host_id === host?.id);
    select.replaceChildren();
    if (!entries.length) {
      select.append(element("option", "Register a Compose project for this host"));
      select.firstChild.value = "";
    }
    for (const project of entries) {
      const option = element("option", project.project);
      option.value = project.project;
      select.append(option);
    }
    if (entries.some((entry) => entry.project === current)) select.value = current;
  }

  function drawHistory() {
    const list = $("rollout-history");
    list.replaceChildren();
    const apt = (history.apt || []).filter((entry) =>
      entry.hosts?.some((step) => step.host_id === host?.id));
    const compose = (history.compose || []).filter((entry) => sameRoute(entry.target, host));
    const count = apt.length + compose.length;
    show("rollout-history-panel", count > 0);
    setText("rollout-history-summary", "APT and Compose rollout history (" + count + ")");
    for (const [workflow, records] of [["apt", apt], ["compose", compose]]) {
      for (const entry of records) {
        const reference = (entry.id || entry.plan_digest).slice(0, 12);
        const name = workflow === "apt" ? "APT rollout" : "Compose · " + entry.project + " / " + entry.service;
        const row = element("li", "");
        if (agentReady) {
          const evidence = details(entry);
          evidence.firstChild.textContent = name + " · " + reference;
          row.append(evidence);
        } else {
          const button = element("button", name + " · " + reference);
          button.type = "button";
          button.className = "secondary";
          button.addEventListener("click", () => {
            historyDialog.close();
            selectWorkflow(workflow, "rollouts");
            renderRollout(entry);
          });
          row.append(button);
        }
        list.append(row);
      }
    }
  }

  async function loadHistory() {
    history = await request("/api/maintenance/history");
    drawHistory();
  }

  $("open-update-history").addEventListener("click", async () => {
    if (!host || busy || historyDialog.open) return;
    const selected = host;
    setText("update-history-host", host.id);
    setText("update-history-status", "Loading saved update records…");
    show("update-history-status", true);
    historyDialog.showModal();
    const results = await Promise.allSettled([loadHistory(), loadDockerHistory(selected)]);
    if (host !== selected) return;
    const unavailable = results.some((result) => result.status === "rejected");
    const hasRecords = ["apt-agent-installed", "apt-skipped-packages", "docker-agent-receipt", "compose-stack-history",
      "rollout-history-panel", "docker-history-panel", "last-update-operation"].some((id) => !$(id).hidden);
    setText("update-history-status", unavailable ? "Some update records could not be loaded." : "No update records for this server.");
    show("update-history-status", unavailable || !hasRecords);
  });

  async function loadProjects() {
    projects = (await request("/api/maintenance/projects")).projects;
    drawProjects();
  }

  function resetReviews() {
    reviewedPlan = undefined;
    reviewedRollout = undefined;
    aptPreview = undefined;
    $("open-plan-form").reset();
    $("open-rollout-form").reset();
    for (const id of ["plan-review", "plan-actions", "apt-plan-rollout-requirements", "rollout-preview", "deploy-apt", "rollout-review", "rollout-actions"]) show(id, false);
  }

  function showUpdateView(view) {
    updateView = view;
    const apt = kind() === "apt";
    const vendor = kind() === "vendor";
    const compose = kind() === "compose";
    const area = apt || vendor ? "packages" : "containers";
    setText("maintenance-title", area === "packages" ? "Packages" : "Containers");
    $("update-workflows").setAttribute("aria-label", area === "packages" ? "Package views" : "Container types");
    show("update-views", (apt || compose) && !agentReady);
    for (const button of workflowButtons) {
      button.hidden = button.dataset.area !== area;
      button.setAttribute("aria-pressed", String(button.dataset.workflow === kind()));
    }
    showArea(area);
    for (const button of viewButtons) {
      button.hidden = !apt && button.hasAttribute("data-apt-only");
      button.setAttribute("aria-pressed", String(button.dataset.updateView === updateView));
    }
    show("vendor-workflow", vendor);
    drawFix();
    show("apt-workflow", apt && (agentReady || view === "packages"));
    show("apt-plan-workflow", apt && !agentReady && view === "plans");
    show("apt-rollout-workflow", apt && !agentReady && view === "rollouts");
    show("apt-helper-workflow", apt && !agentReady && view === "helper");
    show("docker-workflow", kind() === "docker" || (compose && (agentReady || view === "packages")));
    setText("container-update-heading", compose ? "Compose stacks and Docker containers" : "Standalone containers");
    show("compose-workflow", compose && !agentReady && view === "plans");
    show("plan-workflow", (apt || compose) && !agentReady && view === "plans");
    show("rollout-workflow", (apt || compose) && !agentReady && view === "rollouts");
  }

  function selectWorkflow(value, view = "packages") {
    if (value !== kind()) {
      resetReviews();
      message("");
      $("docker-search").value = "";
      $("docker-container-filter").value = "all";
      dockerSelection = undefined;
      clearDockerComparison();
      clearDockerReview();
    }
    workflow = value;
    if (value === "docker" || value === "compose") containerWorkflow = value;
    showUpdateView(view);
    drawHistory();
    drawProjects();
    drawDockerInventory();
  }

  function viewForAction(action) {
    if (action === "apt-helper-install" || action === "apt-helper-setup") return "helper";
    if (action === "apt-list-updates" || (action === "apt-fix-check" && agentReady)) return "packages";
    if (/-(preview|start|continue|reconcile|status|rollback)$/.test(action)) return "rollouts";
    return "plans";
  }

  async function display(job) {
    const result = job.result;
    if (result && sameRoute(result.target, host) &&
        ["agent-image-update", "agent-compose-stack-update", "docker-start", "docker-reconcile"].includes(job.action)) {
      $("docker-history-panel").open = false;
    }
    if (result && !job.error && ["apt-start", "apt-continue", "compose-start"].includes(job.action)) {
      $("rollout-history-panel").open = false;
    }
    if (job.action === "agent-compose-stack-update") {
      composeStackProgress = undefined;
      if (sameRoute(result?.target, host)) {
        composeStackResult = result;
        selectedCompose.clear();
        if (result.inventory) dockerInventory = result.inventory;
        if (dockerChecks) {
          for (const service of result.services) if (service.receipt) delete dockerChecks[service.container];
        }
        setText("compose-stack-result-title", result.project + " · " + (job.error ? "Update stopped" : "Update verified"));
        const labels = {pending: "Pending", blocked: "Blocked", verified: "Verified", rolled_back: "Rolled back", unknown: "Unresolved"};
        $("compose-stack-history").open = false;
        const list = $("compose-stack-receipts");
        list.replaceChildren(...result.services.map((service) => {
          const row = element("li", (service.service || service.container) + " · " + (labels[service.state] || service.state));
          if (service.detail) row.append(element("div", service.detail));
          if (service.receipt?.observation?.image) {
            row.append(element("div", service.receipt.observation.image));
            if (service.state === "verified") row.append(element("div", imageVerification(service.receipt.observation)));
          }
          return row;
        }));
        selectWorkflow("compose");
      }
      message(job.error);
      return;
    }
    if (job.action === "agent-image-readiness") {
      const detail = job.error || (result?.state === "blocked" ? result.detail : "");
      if (detail && dockerCandidate && sameRoute(dockerCandidate.target, host)) {
        setText("docker-plan-prerequisite", "Update blocked. " + detail);
        show("docker-plan-prerequisite", true);
        $("docker-comparison").focus();
      }
      message(detail && !dockerCandidate ? detail : "");
      return;
    }
    if (isAgentAPT(job.action)) {
      if (sameRoute(result?.target, host)) {
        if (job.action !== "agent-apt-refresh") aptAgentReport = result;
        updates = result.updates;
        selectedAPT.clear();
        $("apt-override-phasing").checked = false;
        selectRequiredAPT();
        drawAPTUpdates();
      }
      if (job.action === "agent-apt-refresh") {
        message(job.error || result?.check_error || "Package lists refreshed.");
      } else {
        message(result?.error === job.error ? "" : job.error);
      }
      if (job.action === "agent-apt-fix" && finding && sameRoute(finding.target, host)) {
        reviewedFix = undefined;
        setText("apt-fix-status", finding.advisory + " · " + finding.package + ":" + finding.architecture + " · " +
          (result?.advisory_verification ? advisoryResult(result.advisory_verification)
            : job.error || "The advisory outcome could not be confirmed."));
        drawFix();
      }
      return;
    }
    if (job.action.startsWith("agent-")) {
      if (job.action === "agent-image-update") {
        if (result?.inventory && dockerChecks && dockerCandidate) delete dockerChecks[dockerCandidate.container];
        if (job.error_code === "registry_token_origin") showDockerIssuerHint(job.error);
        else clearDockerComparison();
        if (result?.inventory && sameRoute(result.target, host)) {
          dockerInventory = result.inventory;
          dockerSelection = undefined;
          drawDockerInventory();
        }
      }
      if (result) drawAgentResult(result);
      const installed = (job.action === "agent-install" || job.action === "agent-reenroll") && result?.state === "ready";
      const imageStatus = job.action === "agent-image-update" && {
        verified: result?.receipt?.observation ? imageVerification(result.receipt.observation) : "Image update verified.",
        rolled_back: "The previous image was restored after the replacement could not be verified.",
      }[result?.state];
      message(job.error || imageStatus || (installed ? result.detail || "Host agent is ready." : ""));
      return;
    }
    if (result && !job.error && job.action === "compose-register" && sameRoute(dockerInventory?.target, host) &&
        result.host_id === host.id && kind() === "compose") {
      for (const row of dockerInventory.images) {
        if (row.container.compose_project === result.project && row.compose_directory === result.directory &&
            row.compose_files?.join(",") === result.files.map((file) => file.path).join(",")) {
          row.compose_registered = true;
          delete row.previous_compose_path;
        }
      }
      await loadProjects();
      composeScanAttempted = false;
      drawDockerInventory();
      message("Compose project location verified and saved.");
      return;
    }
    if (result && job.action.startsWith(kind() + "-")) {
      if (kind() !== "vendor") showUpdateView(viewForAction(job.action));
      if ((kind() === "apt" || kind() === "compose") && result.digest && result.plan) {
        renderPlan(result);
        $("plan-review").focus();
      }
      if (result.plans?.length) renderPreview(result);
      if ((result.id && result.hosts) || (result.plan_digest && result.state)) renderRollout(result);
      if (job.action === "compose-register" && !job.error) await loadProjects();
    }
    if ((job.action === "docker-inventory" || job.action === "docker-check-all") && result) {
      if (!sameRoute(result.target, host)) return;
      dockerInventory = result;
      dockerChecks = result.checks;
      dockerSelection = undefined;
      clearDockerComparison();
      dockerAccessNeeded = false;
      drawDockerInventory();
      drawDockerAccess();
      message("");
    } else if ((job.action === "docker-inventory" || job.action === "docker-check-all") && job.error) {
      dockerAccessNeeded = job.error_code === "docker_socket_denied";
      drawDockerAccess();
      message(dockerAccessNeeded ? "" : job.error);
    } else if (job.action === "docker-check-update" && result) {
      const id = result.tags?.container_id || result.comparison?.container_id;
      if (id === dockerSelection?.container.id && sameRoute(result.target, host)) {
        dockerChecks ??= {};
        dockerChecks[id] = {status: result.status, check: result, tokenOrigin: dockerIssuer};
        drawDockerInventory();
      }
      if (result.tags) showDockerTags(result);
      else if (result.comparison) showDockerComparison(result);
      message("");
    } else if (["docker-check-update", "docker-compare", "docker-find-tags"].includes(job.action) && job.error_code === "registry_token_origin") {
      showDockerIssuerHint(job.error);
      message("");
    } else if (job.action === "docker-compare" && result) {
      showDockerComparison(result);
      message("");
    } else if (job.action === "docker-find-tags" && result) {
      showDockerTags(result);
      message("");
    } else if (job.action === "docker-access-review" || job.action === "docker-access-grant") {
      if (!result || sameRoute(result.target, host)) {
        dockerAccess = result;
        if (result?.state === "verified" || result?.state === "already_accessible") dockerAccessNeeded = false;
        if (result?.inventory) {
          dockerInventory = result.inventory;
          drawDockerInventory();
        }
        drawDockerAccess();
      }
      message(job.error || result?.inventory_error);
    } else if (job.action.startsWith("docker-") && result?.digest) {
      if (sameRoute(result.plan.target, host)) drawDockerRecord(result);
      message(job.error || (result.state === "verified" && result.observation ? imageVerification(result.observation) : ""));
    } else if (job.action === "apt-list-updates" && result) {
      updates = result;
      selectedAPT.clear();
      $("apt-override-phasing").checked = false;
      selectRequiredAPT();
      drawAPTUpdates();
      drawAPTAgentReport();
      message("");
    } else if (job.action === "apt-fix-check" && result) {
      showFix(result);
      message("");
    } else if (job.action === "apt-fix-check" && job.error) {
      setText("apt-fix-status", job.error);
      message(job.error);
    } else if (job.action === "apt-helper-install" && result) {
      if (sameRoute(result.target, host)) {
        setText("apt-helper-installation-result", "APT helper installation verified on " + host.id +
          " · Sequence " + result.sequence + " · SHA-256 " + result.sha256);
        show("apt-helper-installation-result", true);
        if (helperSetup) helperSetup = {...helperSetup, helper: true};
        drawHelperSetup();
      }
      message("");
    } else if (job.action === "apt-helper-setup" && result) {
      if (sameRoute(result.target, host)) {
        helperSetup = result;
        $("apt-helper-install-options").open = Boolean(result.installer && result.trust_key);
        drawHelperSetup();
      }
      message("");
    } else if (job.action === "vendor-refresh" && result) {
      if (sameRoute(result.release, host)) {
        detected = result.release;
        detectionError = "";
        detectionAttempted = true;
        vendorAssessment = result.assessment;
        drawVendor();
      }
      message(job.error || "Vendor data refreshed for " + result.release.host_id +
        " (" + result.snapshot.advisory_count + " advisories). Assessment finished.");
    } else {
      message(job.error || "Operation finished.");
    }
  }

  async function watch(job) {
    while (job.running) {
      if (sameRoute(job.image_progress?.target, host)) {
        const progress = job.image_progress;
        const description = describeImageStage(progress.stage) || {
          connecting: "Connecting to the host…",
          checking: "Checking the running container and the approved image…",
          planning: "Verifying the rollout plan…",
          starting: "Rechecking the plan and requesting the rollout…",
          running: "The host agent is running the rollout. Waiting for its verification result…",
          reloading: "Reloading the container inventory…",
        }[progress.stage] || "Operation in progress…";
        const elapsed = Math.max(0, Math.floor((Date.now() - Date.parse(progress.started_at)) / 1000));
        const time = Number.isFinite(elapsed) ? Math.floor(elapsed / 60) + ":" + String(elapsed % 60).padStart(2, "0") + " elapsed" : "";
        message([progress.workload, description, time].filter(Boolean).join(" · "));
      }
      if (sameRoute(job.compose_progress?.target, host)) {
        composeStackProgress = job.compose_progress;
        drawDockerInventory();
      }
      if (sameRoute(job.apt_progress?.target, host)) {
        aptAgentAction = job.action;
        aptProgress = job.apt_progress;
        drawAPTAgentReport();
      }
      const id = job.id;
      await new Promise((resolve) => setTimeout(resolve, 800));
      try {
        job = await request("/api/maintenance/operation");
      } catch (error) {
        if (!aptAgentAction && !["agent-image-update", "agent-compose-stack-update"].includes(job.action)) throw error;
        throw new Error("Live status was interrupted. The update may still be running. Open Last operation or check Last agent update.");
      }
      if (job.id !== id) {
        throw new Error("The last operation changed in another tab. Check rollout history or open the reference again.");
      }
    }
    await display(job);
    return job;
  }

  async function run(action, input, targets) {
    if (busy) return;
    if (isAgentAPT(action)) {
      aptAgentAction = action;
      drawAPTAgentReport();
    }
    setBusy(true);
    const activity = {
      "docker-check-all": "Checking tracked images for all Docker and Compose containers…",
      "agent-install": "Installing and verifying the host agent…",
      "agent-reenroll": "Re-enrolling and verifying the host agent…",
      "agent-apt-refresh": "Refreshing the server’s package lists…",
      "agent-apt-upgrade": "Refreshing, updating and verifying packages…",
      "agent-apt-upgrade-selected": "Checking and updating the selected package versions…",
      "agent-apt-fix": "Revalidating the approved security update…",
      "agent-image-readiness": "Checking container update requirements…",
      "agent-compose-stack-update": "Checking the selected services, then updating and verifying them one at a time…",
      "agent-image-update": "Connecting to the host…",
    };
    message(activity[action] || "Operation in progress…");
    try {
      const job = await request("/api/maintenance/" + action, input, targets);
      show("last-update-operation", true);
      return await watch(job);
    } catch (error) {
      message(error.message);
    } finally {
      if (aptAgentAction === action) {
        aptAgentAction = "";
        aptProgress = undefined;
        drawAPTAgentReport();
      }
      setBusy(false);
      detectIfNeeded();
    }
  }

  async function resume(openCompleted = false) {
    if (busy) return;
    setBusy(true);
    try {
      const job = await request("/api/maintenance/operation");
      const scope = job.action.split("-")[0];
      show("last-update-operation", Boolean(job.id));
      if (job.id && (job.running || openCompleted)) {
        if (job.running && sameRoute(job.apt_progress?.target, host)) selectWorkflow("apt", "packages");
        const containerScan = ["docker-check-all", "docker-inventory"].includes(job.action);
        if (scope !== "agent" && !(containerScan && kind() === "compose")) {
          selectWorkflow(scope, viewForAction(job.action));
        }
        if (job.running) message("Operation in progress…");
        await watch(job);
      }
      if (updateView === "rollouts") await loadHistory();
      if (kind() === "compose") await loadProjects();
    } catch (error) {
      message(error.message);
    } finally {
      if (aptAgentAction) {
        aptAgentAction = "";
        aptProgress = undefined;
        selectedAPT.clear();
        drawAPTAgentReport();
      }
      setBusy(false);
      detectIfNeeded();
    }
  }

  function submit(id, handle) {
    $(id).addEventListener("submit", (event) => {
      event.preventDefault();
      if (!busy) handle(event.currentTarget.elements);
    });
  }

  function ask(action, input, reference, title, effect, issuer = false, targets, aptReview) {
    if (busy) return;
    const phasedUpdate = action === "agent-apt-upgrade-selected" && !aptReview;
    const acknowledge = Boolean(aptReview) || phasedUpdate || ["docker-access-grant", "docker-approve", "docker-start", "agent-image-update", "agent-apt-fix", "agent-compose-stack-update"].includes(action);
    pending = {action, input, reference, issuer, targets, acknowledge, phasedUpdate};
    confirmation.reset();
    setText("confirmation-title", title);
    setText("confirmation-effect", effect);
    setText("confirmation-digest", reference || "");
    setText("confirmation-reference-label", action === "agent-reenroll" ? "Type the Host ID" : "Type or paste the full reference");
    setText("confirm-maintenance", title);
    show("confirmation-reference", Boolean(reference) && !acknowledge);
    confirmation.elements.namedItem("confirm").required = Boolean(reference) && !acknowledge;
    show("confirmation-acknowledgement", acknowledge);
    confirmation.elements.namedItem("acknowledge").required = acknowledge;
    setText("confirmation-acknowledgement-text", aptReview ? "I approve this exact group of packages and dependencies." : phasedUpdate
      ? "I approve overriding phased rollout for these exact package versions."
      : action === "agent-apt-fix" ? "I approve installing this exact package version for the advisory."
        : action === "agent-compose-stack-update" ? "I approve these exact images for the selected services."
        : action === "docker-access-grant" ? "Grant root-equivalent Docker access to this account."
        : "I have reviewed this exact container update.");
    const packages = aptReview || (phasedUpdate ? input.selected.map(describeAPTSelection) : []);
    $("confirmation-apt-packages").replaceChildren(...packages.map((pkg) => element("li", pkg)));
    show("confirmation-apt-packages", packages.length > 0);
    show("confirmation-compose-services", false);
    show("confirmation-issuer", issuer);
    dialog.showModal();
    $("confirmation-title").focus();
  }

  $("cancel-maintenance").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => {
    if (dialog.open) return;
    pending = undefined;
    confirmation.reset();
  });
  submit("maintenance-confirmation", async (fields) => {
    if (!pending) return;
    const {action, input, reference, issuer, targets, acknowledge, phasedUpdate} = pending;
    if (acknowledge && !fields.namedItem("acknowledge").checked) return;
    const confirm = acknowledge ? reference : value(fields, "confirm");
    if (reference && confirm !== reference) {
      const input = fields.namedItem("confirm");
      input.setCustomValidity("Enter the exact reviewed reference.");
      input.reportValidity();
      input.setCustomValidity("");
      return;
    }
    if (reference) input.confirm = confirm;
    if (action === "agent-image-update") input.approve_image = true;
    if (action === "agent-apt-fix") input.approve_fix = true;
    if (action === "agent-compose-stack-update") input.approved = true;
    if (phasedUpdate) {
      input.approve_phasing_override = true;
      $("apt-override-phasing").checked = false;
    }
    if (issuer) input.token_origin = value(fields, "token-origin");
    pending = undefined;
    dialog.close();
    confirmation.reset();
    await run(action, input, targets);
  });

  function selectedHost() {
    if (host) return host.id;
    message("Select a registered host in Inventory.");
    return "";
  }

  for (const button of workflowButtons) {
    button.addEventListener("click", async () => {
      if (button.dataset.workflow === kind()) return;
      selectWorkflow(button.dataset.workflow);
      detectIfNeeded();
      if (kind() === "compose") await loadProjects().catch((error) => message(error.message));
    });
  }
  for (const button of viewButtons) {
    button.addEventListener("click", () => {
      showUpdateView(button.dataset.updateView);
      message("");
      if (updateView === "rollouts") loadHistory().catch((error) => message(error.message));
    });
  }
  $("last-update-operation").addEventListener("click", () => {
    historyDialog.close();
    resume(true);
  });
  $("reload-rollouts").addEventListener("click", () => loadHistory().catch((error) => message(error.message)));
  $("detect-release").addEventListener("click", () => detectRelease());
  $("refresh-vendor").addEventListener("click", () => {
    if (sameRoute(detected, host) && detected.supported) {
      vendorAssessment = undefined;
      run("vendor-refresh", {host_id: host.id, registration: host.registration || undefined});
    }
  });
  $("view-vendor-assessment").addEventListener("click", () => {
    if (vendorAssessment && sameRoute(detected, host)) showAssessment(vendorAssessment);
  });
  submit("apt-plan-form", (fields) => {
    const id = selectedHost();
    if (!id) return;
    const execution = {host_key: value(fields, "host-key"), artifact_sha256: value(fields, "artifact"), service: value(fields, "service")};
    const input = {host_id: id, package: value(fields, "package"), security_only: fields.namedItem("security-only").checked};
    const wantsExecution = execution.host_key || execution.service || (!finding && execution.artifact);
    if (wantsExecution && !Object.values(execution).every(Boolean)) {
      message("Enter all three rollout fields, or clear them to create a simulation-only plan.");
      return;
    }
    reviewedPlan = undefined;
    for (const id of ["plan-review", "plan-actions", "apt-plan-rollout-requirements"]) show(id, false);
    if (finding) {
      if (reviewedFix?.status !== "candidate_fixes") return;
      const fixInput = {finding, reviewed: reviewedFix, security_only: input.security_only, use_policy: !wantsExecution};
      if (wantsExecution) fixInput.execution = execution;
      run("apt-fix-plan", fixInput, [id]);
    } else {
      if (wantsExecution) {
        input.execution = execution;
        input.registration = host.registration || undefined;
      } else {
        delete input.host_id;
        input.target = targetOf(host);
      }
      run("apt-plan", input, [id]);
    }
  });
  $("check-apt-helper").addEventListener("click", () => {
    if (!selectedHost()) return;
    helperSetup = undefined;
    run("apt-helper-setup", {target: targetOf(host)}, [host.id]);
  });
  submit("apt-helper-form", async (fields) => {
    if (!selectedHost()) return;
    const reviewed = host;
    const key = value(fields, "host-key") || reviewed.host_key;
    const file = fields.namedItem("bundle").files[0];
    try {
      if (!file || file.size > 11_189_000) throw new Error("Choose a signed helper bundle under 11 MiB.");
      const bundle = JSON.parse(await file.text());
      if (!/^[a-f0-9]{64}$/.test(bundle?.sha256) || !Number.isSafeInteger(bundle.sequence) ||
          bundle.sequence < 1 || !["amd64", "arm64"].includes(bundle.architecture)) {
        throw new Error("The file is not a valid helper bundle.");
      }
      if (reviewed !== host) throw new Error("The selected server changed. Review the helper installation again.");
      const destination = reviewed.destination + (reviewed.bastion ? " via " + reviewed.bastion : "");
      ask("apt-helper-install", {
        host_id: reviewed.id, destination: reviewed.destination, bastion: reviewed.bastion || "",
        registration: reviewed.registration || undefined, host_key: key, bundle,
      }, bundle.sha256, "Install APT helper",
      "Sequence " + bundle.sequence + " · " + bundle.architecture + " · " + reviewed.id + " (" + destination + ").");
    } catch (error) {
      message(error.message);
    }
  });
  submit("compose-register-form", (fields) => {
    const id = selectedHost();
    if (!id) return;
    ask("compose-register", {host_id: id, registration: host.registration || undefined, project: value(fields, "project"), directory: value(fields, "directory"),
      files: lines(value(fields, "files")), replace: fields.namedItem("replace").checked}, null,
    "Save Compose registration", "Record the reviewed file fingerprints for this project on " + id + ".");
  });
  submit("compose-plan-form", (fields) => {
    const id = selectedHost();
    if (!id) return;
    ask("compose-plan", {host_id: id, registration: host.registration || undefined, project: value(fields, "project"), container: value(fields, "container"),
      image: value(fields, "image")}, null, "Create Compose plan", "Check the registered project and the exact image digest for " + id + ".", true);
  });
  submit("open-plan-form", (fields) => run(kind() + "-show", {id: value(fields, "id")}));
  const planTarget = (record) => (record.plan.target || record.plan.evidence.target).host_id;
  const rolloutTargets = (job) => job.hosts ? job.hosts.map((step) => step.host_id) : [job.target.host_id];

  $("approve-plan").addEventListener("click", () => {
    if (!reviewedPlan) return;
    ask(kind() + "-approve", {id: reviewedPlan.digest}, reviewedPlan.digest, "Approve plan",
      "Record local approval for this exact plan after revalidating its evidence.", kind() === "compose", [planTarget(reviewedPlan)]);
  });
  $("preview-single-apt").addEventListener("click", () => {
    if (!reviewedPlan?.approval || !reviewedPlan.plan.execution || busy) return;
    showUpdateView("rollouts");
    clearPreview();
    form("apt-rollout-form").namedItem("digests").value = reviewedPlan.digest;
    run("apt-preview", {digests: [reviewedPlan.digest]});
  });
  $("use-apt-plan").addEventListener("click", () => {
    if (!reviewedPlan || !reviewedPlan.approval) return;
    const field = form("apt-rollout-form").namedItem("digests");
    const digests = lines(field.value);
    if (!digests.includes(reviewedPlan.digest)) {
      field.value = [...digests, reviewedPlan.digest].join("\n");
      clearPreview();
    }
    showUpdateView("rollouts");
    loadHistory().catch((error) => message(error.message));
    field.focus();
  });
  const clearPreview = () => {
    aptPreview = undefined;
    show("rollout-preview", false);
    show("deploy-apt", false);
  };
  form("apt-rollout-form").namedItem("digests").addEventListener("input", clearPreview);
  submit("apt-rollout-form", (fields) => {
    clearPreview();
    run("apt-preview", {digests: lines(value(fields, "digests"))});
  });
  $("deploy-apt").addEventListener("click", () => {
    if (!aptPreview) return;
    ask("apt-start", {digests: aptPreview.plans.map((record) => record.digest)}, aptPreview.id, "Start APT rollout",
      "Apply the canary first. Followers proceed only after verification of the preceding host.", false, aptPreview.plans.map(planTarget));
  });
  $("deploy-compose").addEventListener("click", () => {
    if (!reviewedPlan || !reviewedPlan.approval) return;
    ask("compose-start", {id: reviewedPlan.digest}, reviewedPlan.digest, "Deploy Compose image",
      "Replace the reviewed service at the exact approved platform digest and verify its health.", true, [planTarget(reviewedPlan)]);
  });
  submit("open-rollout-form", (fields) => run(kind() + "-status", {id: value(fields, "id")}));
  $("reconcile-rollout").addEventListener("click", () => {
    if (reviewedRollout) {
      run(kind() + "-reconcile", {id: reviewedRollout.id || reviewedRollout.plan_digest}, rolloutTargets(reviewedRollout));
    }
  });
  $("continue-rollout").addEventListener("click", () => {
    if (!reviewedRollout?.id) return;
    const id = reviewedRollout.id;
    ask("apt-continue", {id}, id, "Continue APT rollout", "Continue with the pending approved plans after verification.", false, rolloutTargets(reviewedRollout));
  });
  $("rollback-compose").addEventListener("click", () => {
    if (!reviewedRollout?.plan_digest) return;
    const id = reviewedRollout.plan_digest;
    ask("compose-rollback", {id}, id, "Roll back Compose image",
      "Restore the previous verified image and check the replacement. Data recovery is a separate operation.", false, rolloutTargets(reviewedRollout));
  });

  return {
    resume,
    checkHostAgent,
    async recoverActivity(kind, reference) {
      if (!host || busy) return;
      const selected = host;
      const job = await run("agent-latest", {target: targetOf(host), activity_kind: kind,
        activity_reference: kind === "apt" ? undefined : reference}, [host.id]);
      if (kind === "apt" && job?.result && !job.error && host === selected) {
        const report = await request("/api/maintenance/agent-apt-report", targetOf(selected));
        if (host === selected && sameRoute(report?.target, selected)) {
          aptAgentReport = report;
          if (report.updates) updates = report.updates;
          drawAPTUpdates();
          drawAPTAgentReport();
          drawFix();
        }
      }
      return job;
    },
    setPackageFindings(report) {
      const fixes = report?.freshness === "fresh" ? report.findings.filter((item) => item.result === "affected" && item.candidate_reaches_fix) : [];
      aptSecurityFixes = new Set(fixes.map((item) => item.package + "@" + item.apt_candidate));
      drawAPTUpdates();
    },
    openArea(area) {
      const next = area === "containers" ? containerWorkflow : "apt";
      if (next !== kind()) selectWorkflow(next);
    },
    async refreshVendorFromAssessment() {
      if (!host || busy) return;
      selectWorkflow("vendor");
      vendorAssessment = undefined;
      const selected = host;
      const job = await run("vendor-refresh", {host_id: selected.id, registration: selected.registration || undefined}, [selected.id]);
      if (host === selected && job?.result?.assessment && !job.error) showAssessment(job.result.assessment);
    },
    checkFinding(item) {
      if (!host || busy) return;
      selectWorkflow("apt", agentReady ? "packages" : "plans");
      clearFix();
      $("apt-plan-form").reset();
      const [pkg, architecture] = item.package.split(":");
      finding = {target: targetOf(host), advisory: item.advisory, package: pkg, architecture};
      planFields().namedItem("package").value = selector(pkg, architecture);
      checkFix();
      $("apt-fix-status").focus();
    },
    setHost(selected) {
      if (selected?.id !== host?.id || selected?.destination !== host?.destination ||
          selected?.bastion !== host?.bastion || selected?.registration !== host?.registration ||
          selected?.host_key !== host?.host_key) {
        detected = undefined;
        detectionError = "";
        detectionAttempted = false;
        vendorAssessment = undefined;
        updates = undefined;
        dockerInventory = undefined;
        dockerChecks = undefined;
        composeStackResult = undefined;
        composeStackProgress = undefined;
        composeScanAttempted = false;
        selectedCompose.clear();
        dockerSelection = undefined;
        $("docker-search").value = "";
        $("docker-container-filter").value = "all";
        dockerAccess = undefined;
        dockerAccessNeeded = false;
        helperSetup = undefined;
        aptAgentReport = undefined;
        aptSecurityFixes = new Set();
        selectedAPT.clear();
        $("apt-override-phasing").checked = false;
        aptAgentAction = "";
        aptProgress = undefined;
        agentReady = false;
        agentStatus = undefined;
        agentCheck = undefined;
        $("docker-history-panel").open = false;
        $("rollout-history-panel").open = false;
        show("docker-agent-receipt", false);
        show("docker-history-panel", false);
        if (historyDialog.open) historyDialog.close();
        show("agent-result", false);
        clearDockerReview();
        $("docker-history").replaceChildren();
        clearDockerComparison();
        resetReviews();
        clearFix();
        $("apt-plan-form").reset();
        $("apt-helper-form").reset();
        form("apt-helper-form").namedItem("host-key").value = selected?.host_key || "";
        show("apt-helper-setup", false);
        show("apt-helper-installation-result", false);
      }
      host = selected;
      if (selected) {
        request("/api/maintenance/agents").then((ready) => {
          if (selected !== host) return;
          agentReady = ready.includes(selected.id);
          showUpdateView(updateView);
          drawHostAgent();
          drawAPTUpdates();
          if (!agentReady) return;
          if (!$("maintenance-page").hidden) checkHostAgent();
          return request("/api/maintenance/agent-apt-report", targetOf(selected)).then((report) => {
            if (selected !== host || aptAgentReport || aptAgentAction || !sameRoute(report?.target, host)) return;
            aptAgentReport = report;
            if (!updates && report.updates) updates = report.updates;
            selectRequiredAPT();
            drawAPTUpdates();
            drawAPTAgentReport();
            drawFix();
          });
        }).catch((error) => message(error.message));
      }
      showUpdateView(updateView);
      drawHostAgent();
      drawAPTAgentReport();
      $("check-apt-helper").disabled = busy || !host;
      drawAPTUpdates();
      drawDockerInventory();
      drawDockerAccess();
      drawHelperSetup();
      setText("maintenance-host", host ? "Selected host: " + host.id : "Select a host in Inventory.");
      drawProjects();
      drawVendor();
      detectIfNeeded();
    },
  };
}
