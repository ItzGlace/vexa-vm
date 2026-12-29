(() => {
  "use strict";
  const settings = document.getElementById("alert-settings");
  const feed = document.getElementById("alert-feed");
  if ((!settings && !feed) || !window.VexaPanel) return;
  const { api, escapeHtml, dateTime, confirmAction, toast } = window.VexaPanel;
  const endpoint = "/api/v1/alerts";
  const metrics = {
    host_cpu: ["Host CPU", "Processor usage across the node"],
    host_memory: ["Host memory", "Used physical memory"],
    host_storage: ["Host storage", "Space used on the root filesystem"],
    vm_cpu: ["VM CPU", "CPU usage on each running guest"],
    vm_traffic: ["VM traffic", "Combined incoming and outgoing traffic on each finite quota"],
  };
  const reasons = {
    recovered: "Recovered", disabled: "Rule disabled", changed: "Rule changed",
    removed: "VM removed", stopped: "VM stopped", unlimited: "Quota removed",
  };
  const destinations = {
    configured: "The node sends signed webhook notifications.",
    invalid: "Webhook configuration is invalid. Check the service environment.",
    off: "Notifications appear on the overview. Webhook delivery is off.",
    mock: "Webhook delivery is disabled on the mock backend.",
  };
  const label = row => metrics[row.metric]?.[0] || "Unknown metric";
  const percent = number => Number(number).toLocaleString(undefined, { maximumFractionDigits: 1 }) + "%";
  const subject = row => row.vm_name || (row.vm_id ? "Deleted VM" : "Host");
  const summary = value => value == null ? "Off" : percent(value);
  let busy = false;
  let dirty = false;

  function history(alerts) {
    if (!alerts.length) return '<p class="text-sm text-slate-500">No alerts in the last 30 days.</p>';
    return `<div class="overflow-x-auto" tabindex="0" role="region" aria-label="Alert history">
      <table class="data-table w-full" aria-label="Alert history">
        <thead><tr><th>Resource</th><th>Metric</th><th>Last value</th><th>Limit</th><th>Opened</th><th>Status</th></tr></thead>
        <tbody>${alerts.map(row => `<tr>
          <td>${escapeHtml(subject(row))}</td><td>${escapeHtml(label(row))}</td>
          <td data-sort-value="${Number(row.value)}">${percent(row.value)}</td>
          <td>${percent(row.threshold)}</td>
          <td data-sort-value="${Number(row.opened_at)}">${escapeHtml(dateTime(row.opened_at))}</td>
          <td>${row.closed_at
            ? escapeHtml(reasons[row.reason] || "Closed") + " · " + escapeHtml(dateTime(row.closed_at))
            : `<strong class="text-[var(--danger)]">${row.stale ? "Active · stale sample" : "Active"}</strong>`}
          </td></tr>`).join("")}</tbody>
      </table></div>`;
  }

  function drawSettings({ policy, alerts, can_write: writable, notifications, active_count: count }) {
    dirty = false;
    settings.hidden = false;
    settings.innerHTML = `<div class="min-w-0 space-y-4 p-4">
      <header><h2>Resource alerts</h2>
        <p class="mt-1 text-sm text-slate-500">An alert opens when a fresh reading reaches the threshold and clears when it drops below it.</p>
      </header>
      <form>
        <fieldset ${writable ? "" : "disabled"} class="min-w-0">
          <legend class="sr-only">Alert thresholds</legend>
          ${Object.entries(metrics).map(([key, [title, hint]]) => {
            const on = policy[key] != null;
            return `<div class="flex items-center justify-between gap-2 border-t border-white/10 py-2.5">
              <label class="flex min-w-0 items-center gap-2 text-sm">
                <input type="checkbox" name="enable_${key}" aria-label="Enable ${title}" ${on ? "checked" : ""}>
                <span>${title}<span class="block text-xs text-slate-500">${hint}</span></span>
              </label>
              <label class="flex shrink-0 items-center gap-1 text-sm">
                <span class="sr-only">${title} threshold</span>
                <input class="field max-w-20" name="${key}" type="number" inputmode="numeric"
                  min="1" max="100" step="1" required placeholder="1–100"
                  ${on ? `value="${Number(policy[key])}"` : "disabled"}>
                <span aria-hidden="true">%</span>
              </label>
            </div>`;
          }).join("")}
        </fieldset>
        <div class="mt-3 flex flex-wrap items-center justify-between gap-3">
          <p class="text-xs text-slate-500">${escapeHtml(destinations[notifications] || "Delivery status unavailable.")}</p>
          ${writable ? '<button class="btn-primary" type="submit" disabled>Save thresholds</button>' : '<span class="badge">Read only</span>'}
        </div>
        <p role="alert" class="mt-2 text-sm text-[var(--danger)]"></p>
      </form>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h3>Alert history · ${Number(count)} active</h3>
        <button class="btn-secondary" type="button" data-reload>Refresh</button>
      </div>
      ${alerts.length === 50 ? '<p class="text-xs text-slate-500">Showing the latest 50 alerts, with active alerts first.</p>' : ""}
      ${history(alerts)}
    </div>`;
    settings.querySelector("[data-reload]").onclick = async () => {
      if (busy) return;
      if (dirty && !await confirmAction({
        title: "Discard unsaved thresholds?", message: "Refresh loads the current rules and alert history.", confirmLabel: "Discard and refresh",
      })) return;
      dirty = false;
      settings.querySelector("fieldset").disabled = true;
      const save = settings.querySelector("button[type=submit]");
      if (save) save.disabled = true;
      await refresh();
    };
    if (!writable) return;
    const form = settings.querySelector("form");
    const submit = form.querySelector("button[type=submit]");
    const changes = () => {
      const fields = form.elements;
      const body = { revision: policy.revision };
      const lines = [];
      for (const [key, [title]] of Object.entries(metrics)) {
        const on = fields[`enable_${key}`].checked;
        fields[key].disabled = !on;
        body[key] = on ? fields[key].valueAsNumber : null;
        if (body[key] !== policy[key]) lines.push(`${title}   ${summary(policy[key])} → ${summary(body[key])}`);
      }
      dirty = Boolean(lines.length);
      submit.disabled = !dirty;
      return { body, lines };
    };
    form.addEventListener("input", changes);
    form.onsubmit = async event => {
      event.preventDefault();
      if (busy || !dirty || !form.reportValidity()) return;
      const { body, lines } = changes();
      busy = true;
      submit.disabled = true;
      const fields = form.querySelector("fieldset");
      try {
        if (!await confirmAction({
          title: "Apply alert thresholds?", message: lines.join("\n"), confirmLabel: "Apply changes", danger: false,
        })) return;
        fields.disabled = true;
        const result = await api(endpoint, { method: "PUT", body, timeoutMs: 10000 });
        drawSettings(result);
        toast("Alert thresholds saved", "success");
      } catch (error) {
        form.querySelector("[role=alert]").textContent = error.status === 409
          ? "Another administrator changed the rules. Refresh before editing again."
          : error.message;
      } finally {
        fields.disabled = false;
        submit.disabled = !dirty;
        busy = false;
      }
    };
  }

  function drawFeed({ alerts, active_count: count }) {
    const active = alerts.filter(row => !row.closed_at).slice(0, 4);
    feed.hidden = !active.length;
    if (!active.length) { feed.replaceChildren(); return; }
    if (!feed.querySelector("ul")) {
      feed.innerHTML = `<div class="inventory-bar"><h2 aria-live="polite"></h2>
        <a href="/settings#alerts">History and rules</a></div><ul class="inventory-feed"></ul>`;
    }
    const heading = feed.querySelector("h2");
    const title = `${Number(count)} active alert${count === 1 ? "" : "s"}`;
    if (heading.textContent !== title) heading.textContent = title;
    feed.querySelector("ul").innerHTML = active.map(row => `<li class="flex flex-wrap items-center justify-between gap-2 text-sm">
      <span class="min-w-0 break-words">${row.vm_id ? escapeHtml(subject(row)) + " · " : ""}${escapeHtml(label(row))}
        <strong class="text-[var(--danger)]">${percent(row.value)}</strong> · limit ${percent(row.threshold)}</span>
      <span class="text-xs text-slate-500">${row.stale ? "Stale sample · " : ""}${escapeHtml(dateTime(row.sampled_at))}</span>
    </li>`).join("");
  }

  let interval;
  async function refresh() {
    if (busy) return;
    busy = true;
    try {
      const result = await api(endpoint, { timeoutMs: 10000 });
      if (settings) drawSettings(result);
      if (feed) drawFeed(result);
    } catch (error) {
      const denied = error.status === 403 || error.status === 401;
      if (denied) clearInterval(interval);
      if (denied && feed) { feed.hidden = true; feed.replaceChildren(); }
      const mount = settings || (!denied && feed);
      if (!mount) return;
      mount.hidden = false;
      mount.innerHTML = `<div class="flex flex-wrap items-center gap-2 p-4 text-sm">
        <p role="status">${denied ? "You don’t have permission to view resource alerts." : "Resource alerts could not be loaded."}</p>
        ${denied ? "" : '<button type="button" class="btn-secondary">Retry</button>'}</div>`;
      mount.querySelector("button")?.addEventListener("click", refresh);
    } finally {
      busy = false;
    }
  }
  if (settings) {
    settings.hidden = false;
    settings.innerHTML = '<p role="status" class="p-4 text-sm">Loading alert rules…</p>';
    window.addEventListener("beforeunload", event => {
      if (dirty) { event.preventDefault(); event.returnValue = ""; }
    });
  }
  if (feed) interval = setInterval(() => { if (!document.hidden) refresh(); }, 30000);
  refresh();
})();
