(() => {
  "use strict";
  const create = document.getElementById("create-provisioning");
  const detail = document.getElementById("detail-provisioning");
  if (!create && !detail) return;
  const templates = "/api/v1/provisioning/templates";
  const field = id => document.getElementById("prov-" + id);
  const value = id => field(id).value.trim();
  const bytes = text => new TextEncoder().encode(text).length;
  const list = id => [...new Set(value(id).split(/[,\s]+/).filter(Boolean))];
  let platform = "", imageKey = "", allowed = false, saved = [], busy = false;

  // No names on these inputs. They never enter the generic form serializer,
  // resource profiles, or unredacted review text.
  function read() {
    if (!allowed || !platform || !field("enable")?.checked) return null;
    if (busy) throw Error("Finish the template operation before continuing.");
    const plan = { platform };
    const script = field("script").value;
    if (script.trim()) {
      if (document.getElementById("hardware-guest_agent")?.checked === false) {
        throw Error("Enable the QEMU Guest Agent channel to monitor and retry startup scripts.");
      }
      if (bytes(script) > 65536 || script.includes("\0")) throw Error("Use a startup script of up to 64 KiB without NUL characters.");
      plan.script = script;
      plan.timeout_seconds = Number(value("timeout"));
      if (!Number.isInteger(plan.timeout_seconds) || plan.timeout_seconds < 30 || plan.timeout_seconds > 7200) {
        throw Error("Enter a script timeout of 30–7200 whole seconds.");
      }
    }
    for (const id of ["variables", "user_data"]) {
      if ((platform === "windows" && id === "user_data") || !value(id)) continue;
      let object;
      try { object = JSON.parse(value(id)); } catch { /* Avoid echoing a JSON fragment containing secrets. */ }
      if (!object || Array.isArray(object) || typeof object !== "object") {
        throw Error((id === "variables" ? "Script variables" : "Cloud-config data") + " must be a JSON object.");
      }
      const entries = Object.entries(object);
      if (!entries.length) continue;
      if (id === "variables") {
        if (!plan.script) throw Error("Variables require a startup script.");
        if (entries.length > 32 || entries.some(([k, v]) => !/^[A-Z][A-Z0-9_]{0,31}$/.test(k) ||
            typeof v !== "string" || v.includes("\0") || bytes(v) > 4096)) {
          throw Error("Use up to 32 uppercase variable names and string values of up to 4 KiB.");
        }
      } else if (bytes(JSON.stringify(object)) > 32768 || entries.some(([k, v]) => {
        if (k === "resize_rootfs") return typeof v !== "boolean";
        if (k === "ssh_import_id") return !Array.isArray(v) || v.some(item => typeof item !== "string");
        return !["apt", "yum_repos", "snap", "ca_certs", "growpart"].includes(k) ||
          !v || typeof v !== "object" || Array.isArray(v);
      })) {
        throw Error("Use the listed cloud-config keys with valid values and keep the data under 32 KiB.");
      }
      plan[id] = object;
    }
    if (platform === "linux") {
      const packages = list("packages"), users = list("users");
      if (packages.length > 64 || packages.some(p => !/^[a-zA-Z0-9][a-zA-Z0-9+._-]{0,95}$/.test(p))) {
        throw Error("Enter up to 64 distribution package names without flags or URLs.");
      }
      if (users.length > 16 || users.some(u => !/^[a-z_][a-z0-9_-]{0,30}$/.test(u) ||
          u === "root" || u === document.getElementById("create-user")?.value)) {
        throw Error("Use up to 16 Linux account names, excluding root and the guest administrator.");
      }
      if (packages.length) plan.packages = packages;
      if (users.length) plan.users = users;
      if (field("upgrade").checked) plan.upgrade = true;
      if (value("locale")) plan.locale = value("locale");
      if (value("timezone")) {
        if (!/^[A-Za-z0-9_+-][A-Za-z0-9_+/-]{0,127}$/.test(value("timezone"))) throw Error("Enter an IANA time zone such as Europe/London.");
        plan.timezone = value("timezone");
      }
    }
    if (Object.keys(plan).length === 1) throw Error("Configure at least one first-boot option or turn off custom provisioning.");
    return plan;
  }

  function summary() {
    const p = read();
    if (!p) return "Image defaults";
    return [
      p.platform === "linux" ? "Cloud-init" : "Cloudbase-Init",
      p.locale, p.timezone, p.upgrade && "Package upgrades",
      p.packages?.length && "Packages · " + p.packages.join(", "),
      p.users?.length && "Locked users · " + p.users.join(", "),
      p.user_data && "Cloud-config · " + Object.keys(p.user_data).join(", "),
      p.variables && Object.keys(p.variables).length + " script variables",
      p.script && (p.platform === "linux" ? "Bash" : "PowerShell") + " · " + p.timeout_seconds + " s timeout"
    ].filter(Boolean).join(" · ");
  }

  function setImage(image) {
    const family = String(image?.os_family || "").toLowerCase();
    const windows = family.includes("windows");
    const format = String(image?.metadata?.format || image?.format || "").toLowerCase();
    const source = image?.metadata?.guest_tools_provisioner?.toLowerCase?.()?.trim();
    const compatible = image?.supports_cloud_init && !family.includes("routeros") &&
      !image.metadata?.preconfigured_appliance && !String(image.install_mode || image.provisioning_mode).startsWith("manual") &&
      (!format || ["qcow2", "raw"].includes(format)) &&
      (windows ? ["cloudbase-init", "cloudbase_nocloud", "cloudbase-init-nocloud"].includes(source)
        : !source || ["cloud-init", "cloud_init"].includes(source));
    const next = compatible ? (windows ? "windows" : "linux") : "";
    const key = String(image?.id || image?.slug || "");
    if (key === imageKey && next === platform) return;
    // Never carry script contents into a different installation by accident.
    imageKey = key;
    platform = next;
    if (create && allowed) draw();
  }

  function fill(p) {
    field("script").value = p.script || "";
    field("timeout").value = p.timeout_seconds ?? 600;
    for (const k of ["variables", "user_data"]) {
      if (field(k)) field(k).value = Object.keys(p[k] || {}).length ? JSON.stringify(p[k], null, 2) : "";
    }
    if (platform === "linux") {
      field("packages").value = (p.packages || []).join(", ");
      field("users").value = (p.users || []).join(", ");
      field("upgrade").checked = !!p.upgrade;
      field("locale").value = (p.locale || "").trim().replace("_", "-").replace(".UTF-8", "");
      field("timezone").value = p.timezone || "";
    }
    field("script-group").open = !!p.script;
    if (field("data-group")) field("data-group").open = !!value("user_data");
    field("enable").dispatchEvent(new Event("change", { bubbles: true }));
  }

  function listTemplates(id = "") {
    const select = field("template");
    if (!select) return;
    const items = saved.filter(t => t.platform === platform);
    select.replaceChildren(new Option(items.length ? "Select a saved template" : "No templates for this OS", ""));
    for (const item of items) select.add(new Option(item.name, item.id));
    select.value = id;
    select.disabled = !items.length;
    select.onchange = () => { field("delete").disabled = field("load").disabled = !select.value; };
    select.onchange();
  }

  async function manage(action) {
    if (busy) return;
    const { api, confirmAction } = window.VexaPanel;
    const id = value("template");
    const group = field("options");
    const name = value("name");
    const message = field("message");
    let plan;
    message.textContent = "";
    try {
      if (action === "save") {
        if (!/^[a-zA-Z0-9_. -]{1,64}$/.test(name)) throw Error("Enter a template name of 1–64 letters, numbers, spaces, dots, underscores or hyphens.");
        plan = read();
      }
      busy = true;
      group.disabled = true;
      const confirmed = await confirmAction({
        title: { save: "Save private template?", load: "Replace first-boot options?", delete: "Delete this template?" }[action],
        message: {
          save: "The panel will store your script, variables and configuration encrypted under your account. Remove any embedded credentials before saving.",
          load: "Loading replaces the current custom provisioning settings. Review the script before creating the guest.",
          delete: "This removes the saved template. Existing virtual machines and this draft stay unchanged."
        }[action],
        confirmLabel: { save: "Save template", load: "Load template", delete: "Delete template" }[action],
        danger: action !== "save"
      });
      if (!confirmed || !group.isConnected) return;
      const url = templates + "/" + encodeURIComponent(id);
      if (action === "load") {
        const result = await api(url);
        if (!group.isConnected) return;
        if (result.plan.platform !== platform) throw Error("This template requires another operating system.");
        fill(result.plan);
        message.textContent = "Template loaded. Review all first-boot options.";
      } else {
        if (action === "delete") {
          await api(url, { method: "DELETE" });
          saved = saved.filter(t => t.id !== id);
          listTemplates();
          message.textContent = "Template deleted.";
        } else {
          const result = await api(templates, { method: "POST", body: { name, plan } });
          saved.push({ name, platform: plan.platform, id: result.id });
          listTemplates(result.id);
          if (group.isConnected) field("name").value = "";
          message.textContent = "Private template saved.";
        }
      }
    } catch (error) {
      message.textContent = error.message;
    } finally {
      busy = false;
      group.disabled = false;
    }
  }

  function draw() {
    if (!platform) {
      create.innerHTML = '<p class="builder-notice">Custom provisioning requires a Linux cloud-init image or a Windows image declaring Cloudbase-Init NoCloud.</p>';
      return;
    }
    const linux = platform === "linux";
    create.innerHTML = `
      <label class="builder-check"><input type="checkbox" id="prov-enable">
        <span>Customize first boot<small>${linux ? "Linux cloud-init" : "Windows Cloudbase-Init"} · Applies once inside this guest.</small></span></label>
      <fieldset id="prov-options" class="min-w-0" disabled hidden>
        <legend class="sr-only">First-boot configuration</legend>
        <div class="flex flex-wrap items-end gap-2 mt-3">
          <label class="w-full min-w-0 sm:flex-1"><span class="label">Private templates</span><select id="prov-template" class="field"></select></label>
          <button id="prov-load" type="button" class="btn-secondary">Load</button>
          <button id="prov-delete" type="button" class="btn-secondary">Delete</button>
        </div>
        ${linux ? `<div class="builder-fields">
          <label><span class="label">Locale</span><select id="prov-locale" class="field"><option value="">Node default</option><option>en-US</option><option>en-GB</option><option>fa-IR</option></select></label>
          <label><span class="label">Time zone</span><input id="prov-timezone" class="field" autocomplete="off" maxlength="128" placeholder="Node default"></label>
          <label><span class="label">Packages</span><input id="prov-packages" class="field" autocomplete="off" placeholder="curl, jq"></label>
          <label><span class="label">Additional users</span><input id="prov-users" class="field" autocomplete="off" placeholder="deploy, monitor"><small class="builder-hint">Password login starts locked.</small></label>
        </div>
        <label class="builder-check mt-3"><input id="prov-upgrade" type="checkbox"><span>Upgrade installed packages on first boot</span></label>
        <details id="prov-data-group" class="builder-group"><summary>Custom cloud-config</summary>
          <label><span class="label">Additional user data (JSON)</span><textarea id="prov-user_data" class="field font-mono text-xs" rows="4" autocomplete="off" spellcheck="false" placeholder='{"resize_rootfs":true}'></textarea></label>
          <p class="builder-hint">Supported keys include apt, yum_repos, snap, ca_certs, ssh_import_id, growpart and resize_rootfs. Maximum 32 KiB.</p>
        </details>` : ""}
        <details id="prov-script-group" class="builder-group"><summary>Startup script · ${linux ? "Bash" : "PowerShell"}</summary>
          <p class="builder-hint">Runs with guest administrator privileges. Avoid embedded secrets. ${linux ? "Adds qemu-guest-agent for status checks and retries." : "Status checks and retries require QEMU Guest Agent in the image."}</p>
          <label><span class="label">Script (64 KiB maximum)</span><textarea id="prov-script" class="field font-mono text-xs" rows="6" autocomplete="off" autocapitalize="off" spellcheck="false"></textarea></label>
          <div class="builder-fields">
            <label><span class="label">Variables (JSON)</span><textarea id="prov-variables" class="field font-mono text-xs" rows="2" autocomplete="off" spellcheck="false" placeholder='{"REGION":"west"}'></textarea><small class="builder-hint">REGION becomes VEXA_REGION in the guest.</small></label>
            <label><span class="label">Script timeout (seconds)</span><input id="prov-timeout" type="number" class="field" min="30" max="7200" value="600"></label>
          </div>
        </details>
        <div class="flex flex-wrap items-end gap-2 mt-3">
          <label class="w-full min-w-0 sm:flex-1"><span class="label">New template name</span><input id="prov-name" class="field" maxlength="64" autocomplete="off"></label>
          <button type="button" class="btn-secondary" id="prov-save">Save privately</button>
        </div>
        <p class="builder-hint" role="status" id="prov-message"></p>
      </fieldset>`;
    field("enable").onchange = () => {
      field("options").disabled = field("options").hidden = !field("enable").checked;
    };
    for (const action of ["save", "load", "delete"]) field(action).onclick = () => manage(action);
    listTemplates();
  }

  async function start() {
    create.textContent = "Checking first-boot options…";
    try {
      const result = await window.VexaPanel.api(templates);
      saved = result.templates;
      allowed = true;
      draw();
    } catch (error) {
      create.innerHTML = error.status === 403
        ? '<p class="builder-hint">Custom provisioning requires an administrator session with VM creation access.</p>'
        : '<p class="builder-notice">First-boot settings unavailable. <button type="button" class="btn-secondary">Retry</button></p>';
      const retry = create.querySelector("button");
      if (retry) retry.onclick = start;
    }
  }

  const labels = {
    none: "No custom provisioning", staged: "Waiting for creation", simulated: "Simulated · no guest execution",
    create_failed: "VM creation failed", seeded: "Seed attached", running: "Script running",
    succeeded: "Script succeeded", failed: "Script failed", timed_out: "Script timed out"
  };
  async function loadStatus(action = "") {
    if (busy) return;
    const { api, dateTime, escapeHtml, confirmAction } = window.VexaPanel;
    const id = encodeURIComponent(decodeURIComponent(location.pathname.split("/")[2]));
    const url = `/api/v1/vms/${id}/provisioning`;
    busy = true;
    detail.setAttribute("aria-busy", "true");
    try {
      if (action === "retry" && !await confirmAction({
        title: "Run the startup script again?", message: "This repeats the script inside the guest. Check that repeating partially completed changes is safe.", confirmLabel: "Run again"
      })) return;
      const data = await api(action ? url + "/" + action : url,
        action ? { method: "POST", body: action === "retry" ? { confirm: true } : {} } : {});
      const check = data.has_script && ["seeded", "running", "failed", "timed_out"].includes(data.status);
      detail.innerHTML = `<section class="panel p-4 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2>First boot</h2>
          <span class="badge">${escapeHtml(labels[data.status] || "Pending")}</span>
        </div>
        ${data.status === "seeded" ? '<p class="text-sm text-slate-500">Seed delivery is recorded. Guest setup may still be in progress.</p>' : ""}
        ${data.events?.length ? `<details><summary class="text-sm cursor-pointer">Provisioning log</summary>
          <ol class="mt-2 space-y-1 text-xs">${data.events.map(e => `<li>${escapeHtml(dateTime(e.at))} · ${escapeHtml(labels[e.status] || "Pending")}</li>`).join("")}</ol>
          <p class="text-xs text-slate-500 mt-2">Only status changes are recorded. Script output stays private.</p>
        </details>` : ""}
        <div class="flex flex-wrap gap-2">
          <button class="btn-secondary" type="button" data-prov="">Refresh</button>
          ${check ? '<button class="btn-secondary" type="button" data-prov="probe">Check guest status</button>' : ""}
          ${data.retryable ? '<button class="btn-secondary" type="button" data-prov="retry">Retry script</button>' : ""}
        </div>
        <p role="alert" class="text-sm text-[var(--danger)]"></p>
      </section>`;
      detail.querySelectorAll("[data-prov]").forEach(b => { b.onclick = () => loadStatus(b.dataset.prov); });
    } catch (error) {
      if (error.status === 403 && !action) {
        detail.hidden = true;
        return;
      }
      if (!detail.querySelector("[role=alert]")) {
        detail.innerHTML = '<section class="panel p-4"><h2>First boot</h2><p class="text-sm" role="alert"></p><button class="btn-secondary" type="button">Refresh</button></section>';
        detail.querySelector("button").onclick = () => loadStatus();
      }
      detail.querySelector("[role=alert]").textContent = error.message;
    } finally {
      busy = false;
      detail.removeAttribute("aria-busy");
    }
  }

  if (create) window.VexaProvision = Object.freeze({ read, summary, setImage });
  const init = () => create ? start() : loadStatus();
  if (window.VexaPanel) init();
  else document.addEventListener("DOMContentLoaded", init, { once: true });
})();
