(() => {
  "use strict";

  const root = document.getElementById("vm-backups");
  const route = location.pathname.match(/^\/vms\/([^/]+)\/?$/);
  if (!root || !route || !window.VexaPanel) return;
  const { api, escapeHtml: esc, dateTime, confirmAction, toast } = window.VexaPanel;
  const endpoint = `/api/v1/vms/${route[1]}/backups`;
  const tab = root.closest("[data-vm-panel]");
  const find = selector => root.querySelector(selector);
  const hour = value => String(value).padStart(2, "0") + ":00";
  const size = value => {
    if (value == null) return "—";
    const unit = Math.min(4, Math.floor(Math.log2(Math.max(1, value)) / 10));
    return `${(value / 1024 ** unit).toFixed(unit ? 1 : 0)} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
  };
  let data, timer;
  let busy = false;
  let editing = false;
  let active = false;

  root.innerHTML = `
    <article class="panel min-w-0 p-4" aria-labelledby="backup-title">
      <header class="flex flex-wrap items-center justify-between gap-3">
        <h2 id="backup-title">Cold backups</h2>
        <div class="flex flex-wrap gap-2">
          <button type="button" data-refresh class="btn-secondary" aria-label="Refresh backup status">Refresh</button>
          <button type="button" data-create class="btn-primary" aria-describedby="backup-state" disabled>Back up now</button>
        </div>
      </header>
      <p id="backup-state" role="status" class="mt-2 text-xs text-slate-500">Loading backup policy…</p>
      <p role="alert" class="mt-2 text-sm text-rose-200" hidden></p>
      <div data-content hidden>
        <p data-mock class="mt-2 text-sm font-medium text-amber-200" hidden>Simulation only. The mock backend does not create backup files.</p>
        <form class="my-4 border-y border-white/10 py-3">
          <fieldset class="flex min-w-0 flex-wrap items-end gap-3">
            <legend class="sr-only">Backup policy</legend>
            <label class="flex min-h-9 items-center gap-2 text-sm"><input type="checkbox" name="enabled">Daily backup</label>
            <label><span class="label">Time (UTC)</span><select class="field" name="hour_utc">
              ${Array.from({ length: 24 }, (_, n) => `<option value="${n}">${hour(n)}</option>`).join("")}
            </select></label>
            <label><span class="label">Keep latest (1–30)</span><input name="retain" type="number" class="field" min="1" max="30" step="1" required></label>
            <button type="submit" class="btn-secondary" disabled>Save policy</button>
          </fieldset>
          <p class="mt-2 text-xs leading-5 text-slate-500">Scheduled backups skip running guests. After a successful backup, retention removes older completed backups, including manual copies.</p>
        </form>
        <p data-empty class="text-sm text-slate-500" hidden>No backup jobs yet.</p>
        <div data-history class="overflow-x-auto" hidden>
          <table class="data-table w-full" aria-label="Backup history">
            <thead><tr><th>Created</th><th>Source</th><th>Status</th><th>Size</th><th>Last verified</th><th>Actions</th></tr></thead>
            <tbody></tbody>
          </table>
        </div>
        <details class="mt-3 text-xs leading-5 text-slate-500">
          <summary class="cursor-pointer">Storage and coverage</summary>
          <p>Each QCOW2 copy contains the current system disk. Memory, VM configuration, TPM state and snapshot history are excluded. Files stay in <code>.vexa-backups/</code> under VM storage. Keep a separate off-host copy for disaster recovery.</p>
        </details>
      </div>
    </article>`;

  const form = find("form");
  const { enabled, retain, hour_utc: time } = form.elements;
  const error = find('[role="alert"]');
  function row(record) {
    const { id, status, created_at, origin, message, size_bytes, verified_at, sha256 } = record;
    const color = status === "complete" ? "text-emerald-200"
      : ["failed", "corrupt"].includes(status) ? "text-rose-200" : "text-slate-500";
    const verify = sha256 && ["complete", "corrupt"].includes(status);
    return `<tr>
      <td data-sort-value="${esc(created_at)}">${esc(dateTime(created_at))}
        <details class="mt-1 text-xs text-slate-500">
          <summary class="cursor-pointer font-mono">${esc(id.slice(0, 8))}…</summary>
          <div class="max-w-52 whitespace-normal break-all">
            <code>${esc(id)}${sha256 && !data.mock ? ".qcow2" : ""}</code>
            ${sha256 ? `<p class="mt-1">SHA-256</p><code>${esc(sha256)}</code>` : ""}
          </div>
        </details>
      </td>
      <td>${origin === "schedule" ? "Daily" : "Manual"}</td>
      <td><span class="badge capitalize ${color}">${esc(status)}</span>
        ${message ? `<p class="mt-1 max-w-56 whitespace-normal break-words text-xs">${esc(message)}</p>` : ""}
      </td>
      <td data-sort-value="${esc(size_bytes)}">${size(size_bytes)}</td>
      <td data-sort-value="${esc(verified_at)}">${esc(dateTime(verified_at))}</td>
      <td>${verify ? `<button type="button" data-verify="${esc(id)}" class="btn-secondary" aria-label="Verify backup ${esc(id.slice(0, 8))}">Verify</button>` : "—"}</td>
    </tr>`;
  }

  function controls() {
    find("[data-refresh]").disabled = busy;
    const locked = busy || !data || active;
    find("[data-create]").disabled = locked || !data.powered_off;
    find("fieldset").disabled = locked;
    time.disabled = !enabled.checked;
    find('[type="submit"]').disabled = !editing;
    for (const button of root.querySelectorAll("[data-verify]")) button.disabled = locked;
  }

  function display() {
    const { backups, schedule, powered_off, mock } = data;
    const job = backups.find(item => ["queued", "running", "verifying"].includes(item.status));
    active = Boolean(job);
    find("[data-content]").hidden = false;
    find("[data-mock]").hidden = !mock;
    find("#backup-state").textContent = job ? `Backup ${job.id.slice(0, 8)} is ${job.status}.`
      : powered_off ? "Guest powered off. Ready for a disk backup."
        : "Shut down the guest and wait for inventory to refresh before creating a backup.";
    if (!editing) {
      enabled.checked = schedule.enabled;
      time.value = schedule.hour_utc;
      retain.value = schedule.retain;
    }
    find("[data-empty]").hidden = Boolean(backups.length);
    find("[data-history]").hidden = !backups.length;
    find("tbody").innerHTML = backups.map(row).join("");
  }

  async function refresh() {
    if (busy) return;
    clearTimeout(timer);
    busy = true;
    controls();
    try {
      data = await api(endpoint, { timeoutMs: 15000 });
      display();
      error.hidden = true;
      if (active && visible()) timer = setTimeout(refresh, 4000);
    } catch (failure) {
      data = null;
      find("[data-content]").hidden = true;
      find("#backup-state").textContent = "Backup status unavailable.";
      error.textContent = failure.status === 403 ? "Administrator access is required." : failure.message;
      error.hidden = false;
    } finally {
      busy = false;
      controls();
    }
  }

  async function submit(action, record) {
    if (busy || !data || active) return;
    const save = action === "save";
    const policy = { enabled: enabled.checked, hour_utc: Number(time.value), retain: Number(retain.value) };
    const limit = save ? policy.retain : data.schedule.retain;
    const retention = `After each successful backup, keep the latest ${limit} completed backups and delete older ones, including manual copies.`;
    const title = save ? "Save backup policy" : record ? "Verify backup" : "Back up now";
    const message = save
      ? `${policy.enabled ? `Daily at ${hour(policy.hour_utc)} UTC when powered off.` : "Daily backups disabled."}\n${retention}`
      : record ? `Check the backup created ${dateTime(record.created_at)} against its stored SHA-256 digest.`
        : `Copy the current system disk of ${data.vm_name}.\n${retention}`;
    busy = true;
    clearTimeout(timer);
    controls();
    try {
      const approved = await confirmAction({
        title, confirmLabel: title, danger: save && limit < data.schedule.retain,
        phrase: record ? "" : data.vm_name,
        message: data.mock ? `Simulation only. No files will change.\n${message}` : message,
      });
      if (!approved) return;
      const url = record ? `${endpoint}/${encodeURIComponent(record.id)}/verify` : endpoint;
      await api(url, {
        method: save ? "PUT" : "POST",
        body: { ...(save ? policy : {}), confirmation: data.vm_name },
        timeoutMs: 15000,
      });
      if (save) editing = false;
      toast(save ? "Backup policy saved" : record ? "Verification requested" : "Backup requested", "success");
    } catch (failure) {
      toast(failure.message, "error", failure.requestId);
    } finally {
      busy = false;
      await refresh();
    }
  }

  form.addEventListener("input", () => { editing = true; controls(); });
  form.addEventListener("submit", event => { event.preventDefault(); submit("save"); });
  find("[data-refresh]").addEventListener("click", refresh);
  find("[data-create]").addEventListener("click", () => submit("create"));
  find("tbody").addEventListener("click", event => {
    const button = event.target.closest("[data-verify]");
    if (!button) return;
    const record = data?.backups.find(item => item.id === button.dataset.verify);
    if (record) submit("verify", record);
  });

  function visible() {
    return !document.hidden && !tab?.hidden && !tab?.classList.contains("hidden");
  }
  function sync() {
    if (visible()) refresh();
    else clearTimeout(timer);
  }
  if (tab) new MutationObserver(sync).observe(tab, { attributeFilter: ["class", "hidden"] });
  document.addEventListener("visibilitychange", sync);
  sync();
})();
