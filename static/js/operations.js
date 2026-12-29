(() => {
  "use strict";

  const { api, confirmAction, dateTime, toast } = window.VexaPanel;
  const annotations = document.querySelector("[data-vm-annotations]");
  const maintenance = document.querySelector("[data-node-maintenance]");
  const banner = document.querySelector("[data-maintenance-banner]");
  const nodePath = "/api/v1/host/maintenance";

  function loadError(root, error, retry) {
    if (!root) return;
    root.innerHTML = `<div class="panel flex flex-wrap items-center justify-between gap-3 p-4">
      <p role="alert" class="text-sm text-rose-300"></p>
      <button type="button" class="btn-secondary">Retry</button></div>`;
    root.querySelector("p").textContent = error.message;
    root.querySelector("button").addEventListener("click", retry);
  }

  function displayMaintenance(record) {
    if (banner) {
      banner.hidden = !record.enabled;
      banner.className = "mb-4 rounded border border-amber-300/30 bg-amber-300/10 px-4 py-3 text-sm text-amber-100 break-words";
      banner.setAttribute("role", "status");
      banner.textContent = record.enabled
        ? `Node maintenance · ${record.reason} — Creation, reinstall, start, resume and reboot are paused.`
        : "";
    }
    if (!maintenance) return;
    maintenance.innerHTML = `<form class="panel mt-4 space-y-3 p-4">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2>Node maintenance</h2><span class="badge">${record.enabled ? "Active" : "Inactive"}</span>
      </div>
      <p class="text-sm text-slate-400">Pause new VM creation, reinstall, start, resume and reboot requests for all users. Running VMs and accepted jobs continue. Shutdown and suspend remain available.</p>
      <label class="block"><span class="label">Reason shown to node operators</span>
        <input name="reason" class="field" required maxlength="240" autocomplete="off"></label>
      <div class="flex flex-wrap items-center justify-between gap-2">
        <p class="text-xs text-slate-500" role="status"></p>
        <button type="submit" class="${record.enabled ? "btn-secondary" : "btn-danger"}">${record.enabled ? "End maintenance" : "Enable maintenance"}</button>
      </div></form>`;
    const form = maintenance.querySelector("form");
    const button = form.querySelector("button");
    const reason = form.elements.reason;
    const status = form.querySelector("[role=status]");
    reason.value = record.reason;
    reason.disabled = record.enabled || !record.can_edit;
    button.hidden = !record.can_edit;
    if (!record.can_edit) status.textContent = "Read only";
    else if (record.updated_at) status.textContent = `Last changed ${dateTime(record.updated_at)}`;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (button.disabled || !record.can_edit) return;
      button.disabled = true;
      try {
        const enabled = !record.enabled;
        const approved = await confirmAction({
          title: `${button.textContent}?`,
          message: enabled
            ? "Pause new installations and power-on requests across this node. This also affects customer links. Existing jobs continue."
            : "Users will be able to install and start VMs according to their permissions.",
          confirmLabel: button.textContent,
          danger: enabled,
        });
        if (!approved) return;
        const result = await api(nodePath, {
          method: "PUT",
          body: { enabled, reason: enabled ? reason.value.trim() : "", revision: record.revision },
        });
        displayMaintenance(result);
        toast(result.enabled ? "Node maintenance enabled" : "Node maintenance ended", "success");
      } catch (error) {
        status.textContent = error.message;
        toast(error.message, "error", error.requestId);
      } finally {
        button.disabled = false;
      }
    });
  }

  async function loadMaintenance() {
    if (maintenance) maintenance.textContent = "Reading node maintenance status…";
    try {
      displayMaintenance(await api(nodePath));
    } catch (error) {
      loadError(maintenance, error, loadMaintenance);
    }
  }

  async function loadAnnotations() {
    const path = `/api/v1/vms/${location.pathname.split("/")[2]}/annotations`;
    annotations.textContent = "Reading tags and notes…";
    let record;
    try {
      record = await api(path);
      if (!Array.isArray(record?.tags) || typeof record.notes !== "string") {
        throw new Error("The node returned an incomplete annotation record.");
      }
    } catch (error) {
      loadError(annotations, error, loadAnnotations);
      return;
    }
    annotations.innerHTML = `<form class="panel space-y-3 p-4">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h2>Tags and notes</h2><span class="text-xs text-slate-500" role="status"></span>
      </div>
      <label class="block"><span class="label">Inventory tags</span>
        <input class="field" name="tags" maxlength="542" spellcheck="false" placeholder="production, eu-west, web">
        <span class="mt-1 block text-xs text-slate-500">Separate up to 16 tags with commas. Use letters, digits, periods, underscores, colons or hyphens.</span>
      </label>
      <label class="block"><span class="label">Operator notes</span>
        <textarea class="field resize-y" rows="3" name="notes" maxlength="4096"></textarea>
        <span class="mt-1 block text-xs text-slate-500">Visible to users with VM read access. Keep credentials out of notes.</span>
      </label>
      <div class="flex flex-wrap items-center justify-end gap-2">
        <button class="btn-secondary" type="reset">Discard changes</button>
        <button class="btn-primary" type="submit">Save tags and notes</button>
      </div></form>`;
    const form = annotations.querySelector("form");
    const { tags, notes } = form.elements;
    const controls = form.querySelectorAll("button");
    const status = form.querySelector("[role=status]");
    const sync = () => {
      tags.defaultValue = tags.value = record.tags.join(", ");
      notes.defaultValue = notes.value = record.notes;
      status.textContent = !record.can_edit ? "Read only" : record.updated_at ? `Saved ${dateTime(record.updated_at)}` : "";
      tags.readOnly = notes.readOnly = !record.can_edit;
      controls.forEach((button) => { button.hidden = !record.can_edit; });
    };
    sync();
    let saving = false;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (saving || !record.can_edit) return;
      saving = true;
      controls.forEach((button) => { button.disabled = true; });
      tags.readOnly = notes.readOnly = true;
      try {
        record = await api(path, {
          method: "PUT",
          body: {
            vm_id: record.vm_id, revision: record.revision, notes: notes.value,
            tags: tags.value.split(",").map((item) => item.trim()).filter(Boolean),
          },
        });
        sync();
        toast("Tags and notes saved", "success");
      } catch (error) {
        status.textContent = error.message;
        toast(error.message, "error", error.requestId);
      } finally {
        saving = false;
        tags.readOnly = notes.readOnly = !record.can_edit;
        controls.forEach((button) => { button.disabled = false; });
      }
    });
  }

  if (banner || maintenance) loadMaintenance();
  if (annotations) loadAnnotations();
})();
