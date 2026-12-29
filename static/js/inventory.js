"use strict";
// A single selection and row per guest, including when a phone changes orientation.
window.VexaInventory = async function initInventory({
  $, $$, api, bytes, byteRate, clamp, confirmAction, copyText, escapeHtml: html, followOperation,
  listPayload, normalizeVm, percent, randomUuid, setLiveState, setText, statusBadge, statusInfo, toast,
}) {
  const body = $("#vms-table-body");
  const selectAll = $("#select-all-vms");
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const selected = new Set();
  const busy = new Set();
  let inventory = [];
  let pageItems = [];
  let page = 0;
  let sort = "name";
  let batchRunning = false;
  let loadId = 0;
  const actions = {
    start: ["Start", "Guests will boot using their current configuration."],
    resume: ["Resume", "Paused guests will resume execution."],
    reboot: ["Reboot", "Active connections may be interrupted. Each guest will receive a reboot request."],
    shutdown: ["Shut down", "Each guest will receive a graceful shutdown request."],
    delete: ["Delete", "This permanently removes the selected virtual machines, their managed disks and all guest data."],
  };
  const icons = {
    console: "M3 4h18v13H3zM7 8l3 3-3 3m5 0h4M9 20h6",
    start: "M6 4v16l13-8z",
    resume: "M5 5v14l10-7zM19 5v14",
    shutdown: "M12 2v9M7 5a9 9 0 1 0 10 0",
    details: "M6 9l6 6 6-6",
  };

  function actionButton(vm, key, label, extra = "") {
    const title = html(`${label} ${vm.name}`);
    return `<button type="button" class="vm-tool" title="${title}" aria-label="${title}"
      data-vm-row-action="${key}" ${extra}><svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[key]}"/></svg></button>`;
  }

  function renderRow(vm, index) {
    const href = `/vms/${encodeURIComponent(vm.id)}`;
    const power = { running: "shutdown", stopped: "start", paused: "resume" }[vm.stateKey];
    const pending = batchRunning || busy.has(vm.id);
    const detailsId = `vm-details-${index}`;
    const active = selected.has(vm.id);
    const usage = (value) => vm.metrics ? percent(value, 1) : "—";
    const rate = (value) => vm.metrics ? byteRate(value) : "—";
    const quota = vm.trafficLimit ? bytes(vm.trafficLimit) : "Unlimited";
    const tags = vm.tags.map(tag => `<span class="vm-tag">${html(tag)}</span>`).join("");
    const addresses = vm.ips.map(address => `<button type="button" class="vm-address" data-copy="${html(address)}"
      title="Copy ${html(address)}">${html(address)}</button>`).join("");
    const controls = vm.stateKey === "building" || (!vm.libvirt_uuid && vm.stateKey === "error") ? "" :
      actionButton(vm, "console", "Open console for") +
      (power ? actionButton(vm, power, actions[power][0], pending ? "disabled" : "") : "");

    return `<tr data-vm-row="${html(vm.id)}" class="${active ? "vm-selected" : ""}">
      <td><input type="checkbox" class="h-4 w-4" data-select-vm="${html(vm.id)}" aria-label="Select ${html(vm.name)}" ${active ? "checked" : ""} ${pending ? "disabled" : ""}></td>
      <td><a href="${href}" class="vm-name" title="${html(vm.name)}">${html(vm.name)}</a>
        <small class="truncate" title="${html(vm.hostname)}">${html([vm.osName, vm.osVersion].filter(Boolean).join(" "))}</small>
        ${tags ? `<div class="vm-tags">${tags}</div>` : ""}</td>
      <td>${statusBadge(vm.state)}</td>
      <td data-label="IP address">${addresses || "—"}</td>
      <td data-label="vCPU">${vm.cpu}<small>${usage(vm.cpuPct)}</small></td>
      <td data-label="Memory">${bytes(vm.ramTotal)}<small>${usage(vm.ramPct)}</small></td>
      <td data-label="Disk">${bytes(vm.diskTotal, 0)}<small>${html(vm.disk_format || "—")}</small></td>
      <td data-label="Traffic"><span>${bytes(vm.trafficUsed)} <small class="inline">/ ${quota}</small></span>
        ${vm.trafficLimit ? `<div class="metric-track mt-1.5" aria-hidden="true"><div class="metric-fill" style="width:${clamp(vm.trafficPct)}%"></div></div>` : ""}
        ${vm.trafficBlocked ? '<strong class="block text-xs text-rose-300">Network blocked</strong>' : ""}
      </td>
      <td><div class="flex justify-end gap-1">${controls}${actionButton(vm, "details", "More details for", `aria-expanded="false" aria-controls="${detailsId}"`)}</div></td>
    </tr>
    <tr class="vm-details" id="${detailsId}" hidden><td colspan="9">
      <dl class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div><dt>Hostname</dt><dd>${html(vm.hostname)}</dd></div>
        <div><dt>Disk I/O</dt><dd>Read ${rate(vm.diskReadBps)} · Write ${rate(vm.diskWriteBps)}</dd></div>
        <div><dt>Network · ${vm.portMbps ? `${vm.portMbps} Mbit/s` : "Uncapped"}</dt><dd>RX ${rate(vm.rxBps)} · TX ${rate(vm.txBps)}</dd></div>
        <div><dt>DNS</dt><dd>${html(vm.dns.join(", ") || "Inherited")}</dd></div>
        <div><dt>Guest login</dt><dd>${html(vm.root_username || "—")} ${vm.password_present ? '<button type="button" data-vm-row-action="secret" class="text-orbit-300">Reveal password</button>' : ""}</dd></div>
        <div><dt>Memory in use</dt><dd>${vm.metrics ? bytes(vm.ramUsed) : "—"}</dd></div>
        <div><dt>Public addresses</dt><dd>${html([...vm.publicV4, ...vm.publicV6].join(", ") || "—")}</dd></div>
        <div><dt>Private addresses</dt><dd>${html([...vm.privateV4, ...vm.privateV6].join(", ") || "—")}</dd></div>
      </dl>
    </td></tr>`;
  }

  function updateSelection() {
    const visible = pageItems.filter(vm => !busy.has(vm.id));
    const visibleSelected = visible.filter(vm => selected.has(vm.id)).length;
    selectAll.checked = visible.length > 0 && visibleSelected === visible.length;
    selectAll.indeterminate = visibleSelected > 0 && !selectAll.checked;
    selectAll.disabled = batchRunning || !visible.length;
    $("#bulk-toolbar").classList.toggle("hidden", !selected.size);
    $("#bulk-toolbar").classList.toggle("flex", selected.size > 0);
    setText("#bulk-count", selected.size);
    for (const control of $$("#bulk-toolbar button")) control.disabled = batchRunning;
    for (const control of $$("[data-select-vm]", body)) {
      control.checked = selected.has(control.dataset.selectVm);
      control.closest("tr").classList.toggle("vm-selected", control.checked);
    }
  }

  function render() {
    const query = $("#vm-search").value.trim().toLowerCase();
    const status = $("#vm-state-filter").value;
    const family = $("#vm-family-filter").value;
    const filtered = inventory.filter(vm => (!query || vm.search.includes(query)) &&
      (!status || vm.stateKey === status) && (!family || vm.families.has(family)));
    const direction = sort.startsWith("-") ? -1 : 1;
    const key = sort.replace(/^-/, "");
    const attribute = key === "state" ? "stateKey" : key;
    filtered.sort((a, b) => {
      const order = typeof a[attribute] === "number" ? a[attribute] - b[attribute] : collator.compare(a[attribute], b[attribute]);
      return direction * order || collator.compare(a.name, b.name);
    });
    for (const button of $$("[data-vm-sort]")) {
      if (button.dataset.vmSort === key) button.parentElement.setAttribute("aria-sort", direction === 1 ? "ascending" : "descending");
      else button.parentElement.removeAttribute("aria-sort");
    }
    const picker = $("#vm-sort");
    let active = Array.from(picker.options).find(option => option.value === sort);
    if (!active) {
      const label = $(`[data-vm-sort="${key}"]`).textContent;
      active = new Option(`${label} (${direction === 1 ? "ascending" : "descending"})`, sort);
      picker.add(active);
    }
    picker.value = active.value;
    const size = Number($("#vms-page-size").value);
    page = Math.max(0, Math.min(page, Math.ceil(filtered.length / size) - 1));
    const start = page * size;
    pageItems = filtered.slice(start, start + size);
    body.innerHTML = pageItems.map(renderRow).join("");
    $("#vms-empty").classList.toggle("hidden", inventory.length > 0);
    $("#vms-no-results").classList.toggle("hidden", !inventory.length || filtered.length > 0);
    $("#vms-table-wrap").classList.toggle("hidden", !filtered.length);
    $("#vms-pagination").classList.toggle("hidden", !filtered.length);
    $("#vms-pagination").classList.toggle("flex", filtered.length > 0);
    $("[data-prev-vms]").disabled = !page;
    $("[data-next-vms]").disabled = start + size >= filtered.length;
    setText("#vms-page-label", `${start + 1}–${start + pageItems.length} of ${filtered.length}${filtered.length !== inventory.length ? " matches" : ""}`);
    updateSelection();
  }

  async function load() {
    const generation = ++loadId;
    $("#vms-error").classList.add("hidden");
    $("#vms-loading").classList.remove("hidden");
    try {
      const [payload, tagResponse] = await Promise.all([
        api("/api/v1/vms", { timeoutMs: 30000 }),
        api("/api/v1/vm-tags", { timeoutMs: 10000 }).catch(() => null),
      ]);
      if (generation !== loadId) return;
      const unique = new Map();
      for (const item of listPayload(payload).items) {
        const vm = normalizeVm(item);
        vm.id = String(vm.id);
        vm.tags = tagResponse?.tags?.[vm.id] || vm.tags;
        vm.stateKey = statusInfo(vm.state).key;
        const v4 = [...vm.publicV4, ...vm.privateV4];
        const v6 = [...vm.publicV6, ...vm.privateV6];
        vm.ips = [...v4, ...v6];
        vm.address = vm.ips[0] || "";
        vm.families = new Set([v4.length && "ipv4", v6.length && "ipv6", v4.length && v6.length && "dual"]);
        vm.search = [vm.id, vm.name, vm.hostname, vm.owner, vm.osName, vm.osVersion, ...vm.ips, ...vm.tags].join(" ").toLowerCase();
        unique.set(vm.id, vm);
      }
      inventory = Array.from(unique.values());
      for (const id of selected) if (!unique.has(id)) selected.delete(id);
      const running = inventory.filter(vm => vm.stateKey === "running").length;
      setText("#vm-count-summary", `${inventory.length} total · ${running} running${tagResponse ? "" : " · Tags unavailable"}`);
      render();
      setLiveState("live", "Updated");
    } catch (error) {
      if (generation !== loadId) return;
      $("#vms-error").classList.remove("hidden");
      setText("#vms-error-message", error.message + (error.requestId ? ` · Request ${error.requestId}` : ""));
      setLiveState("error", "Unavailable");
    } finally {
      if (generation === loadId) $("#vms-loading").classList.add("hidden");
    }
  }

  async function runAction(vm, action) {
    const path = `/api/v1/vms/${encodeURIComponent(vm.id)}`;
    const headers = { "Idempotency-Key": randomUuid() };
    const response = action === "delete"
      ? await api(path, { method: "DELETE", headers })
      : await api(`${path}/actions/${action}`, { method: "POST", body: {}, headers });
    await followOperation(response);
  }

  async function rowAction(button) {
    const row = button.closest("tr");
    const id = (row.classList.contains("vm-details") ? row.previousElementSibling : row).dataset.vmRow;
    const vm = inventory.find(item => item.id === id);
    const action = button.dataset.vmRowAction;
    const path = `/api/v1/vms/${encodeURIComponent(id)}`;
    if (action === "details") {
      const details = document.getElementById(button.getAttribute("aria-controls"));
      details.hidden = !details.hidden;
      button.setAttribute("aria-expanded", String(!details.hidden));
      return;
    }
    try {
      if (action === "console") {
        const response = await api(`${path}/vnc-tokens`, { method: "POST", body: {} });
        const link = response?.data?.url || response?.url || response?.link;
        if (!link) throw new Error("The console link was not returned.");
        window.open(link, "_blank", "noopener,noreferrer");
        return;
      }
      if (action === "secret") {
        const response = await api(`${path}/password`);
        const secret = response?.data?.password || response?.password;
        if (!secret) throw new Error("No stored password is available.");
        const dialog = $("#vm-secret-dialog");
        const output = $("#vm-secret-value");
        output.textContent = secret;
        dialog.returnValue = "";
        const timer = setTimeout(() => dialog.close(), 30000);
        dialog.addEventListener("close", () => {
          clearTimeout(timer);
          output.textContent = "";
          if (dialog.returnValue === "copy") copyText(secret, "Password copied");
        }, { once: true });
        dialog.showModal();
        return;
      }
      if (!actions[action] || busy.has(id) || batchRunning) return;
      const [label, message] = actions[action];
      if (!await confirmAction({ title: `${label} ${vm.name}?`, message, confirmLabel: label, danger: false })) return;
      busy.add(id);
      selected.delete(id);
      render();
      try {
        await runAction(vm, action);
        toast(`${vm.name} · ${label} operation completed`, "success");
      } finally {
        busy.delete(id);
        render();
        await load();
      }
    } catch (error) { toast(error.message, "error", error.requestId); }
  }

  function review(action) {
    if (batchRunning || !selected.size || !actions[action]) return;
    const guests = inventory.filter(vm => selected.has(vm.id));
    const [label, message] = actions[action];
    const dialog = $("#bulk-confirm");
    const submit = $("#bulk-submit");
    const phrase = $("#bulk-phrase");
    const required = action === "delete" ? `delete ${guests.length}` : "";
    dialog.returnValue = "";
    setText("#bulk-title", `${label} ${guests.length} virtual machine${guests.length === 1 ? "" : "s"}?`);
    setText("#bulk-message", message);
    setText("#bulk-phrase-label", required);
    $("#bulk-targets").innerHTML = guests.map(vm => `<li class="flex items-center justify-between gap-2 py-2"><span class="break-all">${html(vm.name)}</span>${statusBadge(vm.state)}</li>`).join("");
    $("#bulk-phrase-wrap").classList.toggle("hidden", !required);
    submit.className = required ? "btn-danger" : "btn-primary";
    submit.textContent = label;
    submit.disabled = Boolean(required);
    phrase.value = "";
    phrase.oninput = () => { submit.disabled = phrase.value !== required; };
    dialog.addEventListener("close", () => {
      if (dialog.returnValue === "confirm" && (!required || phrase.value === required)) runBatch(guests, action);
    }, { once: true });
    dialog.showModal();
  }

  async function runBatch(guests, action) {
    batchRunning = true;
    selected.clear();
    render();
    const result = $("#bulk-result");
    const failures = $("#bulk-failures");
    const dismiss = $("[data-dismiss-bulk]");
    dismiss.disabled = true;
    failures.replaceChildren();
    result.classList.remove("hidden");
    let completed = 0;
    let failed = 0;
    let next = 0;
    const update = () => setText("#bulk-summary", `${actions[action][0]} · ${completed} of ${guests.length} processed · ${failed} failed`);
    update();
    // Bound concurrent jobs. A rejected API request or a failed worker is reported by guest.
    async function worker() {
      while (next < guests.length) {
        const vm = guests[next++];
        try { await runAction(vm, action); }
        catch (error) {
          failed++;
          const li = document.createElement("li");
          li.textContent = `${vm.name} · ${error.message}${error.requestId ? " · " + error.requestId : ""}`;
          failures.append(li);
        }
        completed++;
        update();
      }
    }
    try {
      await Promise.all(Array.from({ length: Math.min(3, guests.length) }, worker));
      await load();
    } finally {
      dismiss.disabled = false;
      batchRunning = false;
      render();
    }
  }

  body.addEventListener("change", event => {
    const id = event.target.dataset.selectVm;
    if (!id) return;
    if (event.target.checked) selected.add(id); else selected.delete(id);
    updateSelection();
  });
  body.addEventListener("click", event => {
    const action = event.target.closest("[data-vm-row-action]");
    const address = event.target.closest("[data-copy]");
    if (action) rowAction(action);
    if (address) copyText(address.dataset.copy, "Address copied");
  });
  selectAll.addEventListener("change", () => {
    for (const vm of pageItems) {
      if (busy.has(vm.id)) continue;
      if (selectAll.checked) selected.add(vm.id); else selected.delete(vm.id);
    }
    updateSelection();
  });
  const reset = () => { selected.clear(); page = 0; render(); };
  $("#vm-search").addEventListener("input", reset);
  $("#vm-state-filter").addEventListener("change", reset);
  $("#vm-family-filter").addEventListener("change", reset);
  $("#vms-page-size").addEventListener("change", () => { page = 0; render(); });
  $("#vm-sort").addEventListener("change", event => { sort = event.target.value; page = 0; render(); });
  for (const button of $$("[data-vm-sort]")) button.addEventListener("click", () => {
    const key = button.dataset.vmSort;
    sort = sort === key ? `-${key}` : key;
    page = 0;
    render();
  });
  $("[data-prev-vms]").addEventListener("click", () => { page--; render(); });
  $("[data-next-vms]").addEventListener("click", () => { page++; render(); });
  $("[data-clear-vm-filters]").addEventListener("click", () => {
    for (const item of $$("#vm-search, #vm-state-filter, #vm-family-filter")) item.value = "";
    reset();
    $("#vm-search").focus();
  });
  $("[data-clear-selection]").addEventListener("click", () => { selected.clear(); updateSelection(); });
  $("[data-dismiss-bulk]").addEventListener("click", () => $("#bulk-result").classList.add("hidden"));
  for (const button of $$("[data-bulk-action]")) button.addEventListener("click", () => review(button.dataset.bulkAction));
  for (const button of $$("[data-refresh-vms]")) button.addEventListener("click", load);
  await load();
};
