(() => {
  "use strict";
  const { api, escapeHtml: esc, dateTime, imageLogo } = window.VexaPanel;
  const byId = id => document.getElementById(id);
  const cellDate = time => `<td data-sort-value="${esc(time ?? "")}">${esc(dateTime(time))}</td>`;
  const table = (name, headings, rows) => `<table class="data-table" aria-label="${name}">
    <thead><tr>${headings.map(title => `<th scope="col">${title}</th>`).join("")}</tr></thead>
    <tbody>${rows.join("")}</tbody></table>`;

  function imageTable(images, { bytes, relativeTime, statusBadge }) {
    return table("Images and ISOs", ["Image", "State", "Installation", "Size", "Integrity", "Actions"], images.map(image => {
      const remote = Boolean(image.source_url);
      const downloading = image.status === "downloading";
      const canVerify = Boolean(image.local_path || image.path || remote) && !downloading;
      const verify = remote && !image.available ? "Download &amp; verify" : "Verify";
      const explanation = remote && !image.available ? "Check the SHA-256 digest before publishing the download" : "Hash the local file and check its SHA-256 digest";
      const tools = image.guestTools;
      const features = [
        ["Guest agent", image.guestAgent ? "Supported" : "Not declared"],
        ["UEFI", image.uefi ? "Supported" : "Not declared"],
        ["Cloud-init", image.cloudInit ? "Supported" : "Not declared"],
        ["Vexa Guest Tools", tools?.supported ? (tools.artifact_available ? "Available" : "Artifact missing") : tools?.reason || "Unsupported"],
      ];
      const details = features.map(([key,value]) => `<dt>${key}</dt><dd>${esc(value)}</dd>`).join("");
      const verified = image.verifiedAt ? relativeTime(image.verifiedAt) : "No verification recorded";
      const state = image.enabled === false ? '<span class="badge">Disabled</span>' :
        image.status === "ready" ? '<span class="badge text-emerald-200">Ready</span>' : statusBadge(image.status);
      const progress = downloading ? `<progress aria-label="Download progress" max="100" ${Number.isFinite(image.progress) ? `value="${image.progress}"` : ""}></progress><span>${esc(image.status_message || "Downloading")}</span>` : "";
      return `<tr>
        <td data-sort-value="${esc(image.name)}"><div class="flex items-center gap-2">${imageLogo(image)}
          <div class="min-w-0"><strong>${esc(image.name)}</strong>
          <p class="text-xs text-slate-500">${esc([image.version || image.slug, image.architecture].filter(Boolean).join(" · "))}</p></div></div></td>
        <td>${state}${progress}</td>
        <td data-sort-value="${esc(image.mode)}"><details><summary>${esc(image.mode)}</summary><dl class="media-facts">${details}</dl></details></td>
        <td data-sort-value="${esc(image.sizeBytes || "")}">${image.sizeBytes ? bytes(image.sizeBytes) : "—"}</td>
        <td data-sort-value="${esc(image.verifiedAt ?? "")}"><details><summary title="${esc(dateTime(image.verifiedAt))}">${esc(verified)}</summary>
          <code class="block mt-1">${image.checksum ? "SHA-256 " + esc(image.checksum) : "No expected SHA-256"}</code></details></td>
        <td><div class="flex gap-2 justify-end">
          <button type="button" class="btn-secondary" data-image-action="verify" data-image-id="${esc(image.id)}" ${canVerify ? "" : "disabled"} title="${canVerify ? explanation : "Requires a local file or HTTPS source"}">${verify}</button>
          <button type="button" class="btn-danger" data-image-action="delete" data-image-id="${esc(image.id)}" ${downloading ? "disabled" : ""}>Delete</button>
        </div></td>
      </tr>`;
    }));
  }

  function keyTable(keys, writable) {
    return table("API keys", ["Name", "Status", "Permissions", "Last used", "Expires", "Actions"], keys.map(key => {
      const scopes = key.permissions || key.scopes || [];
      const ips = key.ip_allowlist || [];
      const expired = key.expires_at != null && Number(key.expires_at) <= Date.now() / 1000;
      const status = key.revoked_at ? "Revoked" : expired ? "Expired" : "Active";
      const renew = writable && !key.revoked_at
        ? `<button type="button" class="btn-danger" data-revoke-api-key="${esc(key.id)}">Revoke</button>` : "—";
      return `<tr>
        <td data-sort-value="${esc(key.name)}"><strong>${esc(key.name)}</strong><p class="text-xs text-slate-500 font-mono">${esc(key.prefix || key.id)}…</p></td>
        <td><span class="badge ${status === "Active" ? "text-emerald-200" : "text-rose-200"}">${status}</span></td>
        <td data-sort-value="${scopes.length}"><details><summary>${scopes.length} scopes</summary>
          <code class="block mt-1">${esc(scopes.join(", "))}</code>
          <p class="text-slate-500 mt-1">${ips.length ? "Allowed IPs " + esc(ips.join(", ")) : "No IP restrictions"}</p></details></td>
        ${cellDate(key.last_used_at)}${cellDate(key.expires_at)}<td>${renew}</td>
      </tr>`;
    }));
  }

  async function storage(bytes) {
    const target = byId("host-filesystems");
    if (!target || target.dataset.loading) return;
    target.dataset.loading = "true";
    try {
      const { host } = await api("/api/v1/host", { timeoutMs: 10000 });
      const disks = host?.filesystems || [];
      if (!disks.length) { target.textContent = "The host reported no filesystems."; return; }
      target.innerHTML = table("Host filesystems", ["Mount", "Device", "Capacity", "Used", "Available"], disks.map(disk => {
        const used = Math.max(0, Math.min(100, 100 * disk.used_bytes / disk.total_bytes));
        return `<tr><td><code>${esc(disk.mount_point)}</code></td><td><code>${esc(disk.source)}</code></td>
          <td data-sort-value="${esc(disk.total_bytes)}">${bytes(disk.total_bytes)}</td>
          <td data-sort-value="${esc(disk.used_bytes)}">${bytes(disk.used_bytes)}
            ${Number.isFinite(used) && disk.total_bytes ? `<meter max="100" value="${used}" aria-label="Capacity used">${used.toFixed(1)}%</meter>` : ""}</td>
          <td data-sort-value="${esc(disk.available_bytes)}">${bytes(disk.available_bytes)}</td></tr>`;
      }));
    } catch (error) {
      target.textContent = `Host storage unavailable. ${error.message}`;
    } finally { delete target.dataset.loading; }
  }

  window.VexaAdmin = Object.freeze({ imageTable, keyTable, storage });
  const form = byId("api-key-form");
  if (!form) return;
  const scopes = Array.from(form.querySelectorAll('input[name="scopes"]'));
  const search = byId("scope-search");
  function refreshScopes() {
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    let selected = 0;
    for (const input of scopes) {
      const label = input.closest("label");
      label.hidden = !label.textContent.toLowerCase().includes(query);
      if (!label.hidden) visible++;
      if (input.checked && !input.disabled) selected++;
    }
    byId("scope-count").textContent = `${selected} selected`;
    byId("scope-empty").classList.toggle("hidden", visible > 0);
    form.querySelector('[type="submit"]').disabled = !selected || form.dataset.saving === "true";
  }
  search.addEventListener("input", refreshScopes);
  byId("scope-list").addEventListener("change", refreshScopes);
  byId("clear-scopes").addEventListener("click", () => {
    scopes.forEach(input => { input.checked = false; });
    refreshScopes();
  });
  const dialog = byId("api-key-dialog");
  new MutationObserver(() => {
    if (dialog.open) {
      search.value = "";
      byId("api-key-error").classList.add("hidden");
      refreshScopes();
    }
  }).observe(dialog, { attributes: true, attributeFilter: ["open"] });
  dialog.addEventListener("close", () => form.reset());
  byId("api-key-secret-dialog").addEventListener("close", () => {
    byId("api-key-secret").textContent = "";
  });
  for (const id of ["admin-dialog", "admin-password-dialog"]) {
    const modal = byId(id);
    modal.addEventListener("close", () => {
      modal.querySelector("form").reset();
      modal.querySelector('[role="alert"]').classList.add("hidden");
      modal.querySelectorAll("[data-admin-permission]").forEach(input => {
        input.checked = false;
        input.disabled = true;
      });
      modal.querySelector("[data-admin-create-permissions]")?.classList.add("opacity-40");
    });
  }
  const nav = document.querySelector(".settings-menu");
  nav.addEventListener("keydown", event => {
    const items = [...nav.querySelectorAll("button")];
    const index = items.indexOf(event.target);
    if (index < 0) return;
    const next = { ArrowDown: index + 1, ArrowRight: index + 1, ArrowUp: index - 1, ArrowLeft: index - 1, Home: 0, End: items.length - 1 }[event.key];
    if (!Number.isInteger(next)) return;
    event.preventDefault();
    items[(next + items.length) % items.length].focus();
  });
})();
