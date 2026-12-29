// Resource templates are local to this browser. Never serialize a VM form or
// merge data from storage into a request, even if a saved entry looks valid.
(() => {
  "use strict";

  const key = "vexa.vm.resource-profiles.v1";
  const fields = ["cpu", "ram_mb", "disk_gb"];
  const maxProfiles = 32;

  function profile(label, values) {
    const { cpu, ram_mb, disk_gb } = values;
    if (typeof label !== "string" || !label.trim() || label.length > 48 || /[\u0000-\u001f\u007f]/.test(label)) {
      throw new Error("Enter a template name of 1–48 characters.");
    }
    if (![cpu, ram_mb, disk_gb].every(Number.isSafeInteger)
      || cpu < 1 || cpu > 512 || ram_mb < 256 || ram_mb > 16777216
      || ram_mb % 256 || disk_gb < 5 || disk_gb > 1048576) {
      throw new Error("Check the vCPU, memory and disk values before saving.");
    }
    return { label: label.trim(), cpu, ram_mb, disk_gb };
  }

  function decode(raw) {
    if (raw === null) return [];
    const rows = JSON.parse(raw);
    if (!Array.isArray(rows) || rows.length > maxProfiles) throw new Error("Invalid template list.");
    const profiles = rows.map(row => profile(row.label, row));
    if (new Set(profiles.map(p => p.label)).size !== profiles.length) throw new Error("Duplicate template.");
    return profiles;
  }

  function fits(form, values) {
    // Check current host limits before changing any field. Stored values may
    // have been saved on a node that had more free capacity.
    return fields.every(field => {
      const input = form.elements[field].cloneNode();
      input.value = String(values[field]);
      return input.checkValidity();
    });
  }

  function applySizes(form, item) {
    for (const name of fields) form.elements[name].value = String(item[name]);
    for (const name of fields) form.elements[name].dispatchEvent(new Event("change", { bubbles: true }));
  }

  // Only carry validated integer sizes across pages. A browser fragment need
  // not include even the source guest's name, UUID or image.
  function sizingLink(vm) {
    const item = profile("Reuse", { cpu: vm.vcpus, ram_mb: vm.memory_mib, disk_gb: vm.disk_gib });
    return "/vms/create#sizes=" + fields.map(name => item[name]).join(",");
  }

  function parseSizes(hash) {
    const match = /^#sizes=(\d{1,3}),(\d{1,8}),(\d{1,7})$/.exec(hash);
    if (!match) throw new Error("Invalid resource sizes. No changes applied.");
    return profile("Reuse", { cpu: Number(match[1]), ram_mb: Number(match[2]), disk_gb: Number(match[3]) });
  }

  async function offerReuse(form, capacity, confirm) {
    if (!location.hash.startsWith("#sizes=")) return;
    const hash = location.hash;
    history.replaceState(null, "", location.pathname + location.search);
    try {
      const item = parseSizes(hash);
      if (!(capacity && item.cpu <= capacity.cpu && item.ram_mb <= capacity.ramMiB
        && item.disk_gb <= capacity.diskGiB && fits(form, item))) {
        throw new Error("Insufficient or unknown node capacity. No sizes were changed.");
      }
      if (!await confirm({
        title: "Reuse these resources?",
        message: `${item.cpu} vCPU · ${item.ram_mb} MiB memory · ${item.disk_gb} GiB disk\n\nThe new VM needs its own name, image, network and credentials. Disk contents and guest settings stay with the original VM.`,
        confirmLabel: "Apply sizes", danger: false,
      })) return;
      applySizes(form, item);
      window.VexaPanel.toast("Sizes applied. Review them under Resources.", "success");
    } catch (error) {
      window.VexaPanel.toast(error.message, "error");
    }
  }

  function bindReuseButton() {
    const button = document.querySelector("[data-reuse-resources]");
    const route = location.pathname.match(/^\/vms\/([^/]+)\/?$/);
    if (!button || !route) return;
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        const data = await window.VexaPanel.api("/api/v1/vms/" + route[1], { timeoutMs: 15000 });
        location.assign(sizingLink(data.vm));
      } catch (error) {
        window.VexaPanel.toast(error.message, "error");
      } finally {
        button.disabled = false;
      }
    });
  }

  function init(form, confirmAction) {
    const root = form.querySelector("#resource-profiles");
    if (!root) return;
    root.innerHTML = `
      <div class="flex flex-wrap items-end gap-2">
        <label class="min-w-0 w-full sm:flex-1">
          <span class="label">Resource template</span>
          <select class="field" aria-label="Resource template"></select>
        </label>
        <button type="button" class="btn-secondary" aria-label="Apply resource template" data-apply>Apply</button>
        <button type="button" class="btn-secondary" aria-label="Delete resource template" data-delete>Delete</button>
      </div>
      <details class="mt-2">
        <summary class="cursor-pointer text-sm">Save current resources as a template</summary>
        <p class="builder-hint">Only the name, vCPU, memory and disk sizes are saved. Anyone using this browser on this site can see them.</p>
        <div class="mt-2 flex flex-wrap items-center gap-2">
          <input type="text" class="field min-w-0 sm:flex-1" maxlength="48" autocomplete="off" aria-label="Template name" placeholder="Template name">
          <button type="button" class="btn-secondary" data-save>Save template</button>
        </div>
      </details>
      <div class="mt-2 flex flex-wrap items-center gap-2">
        <button type="button" class="btn-secondary" data-export>Export templates</button>
        <button type="button" class="btn-secondary" data-import>Import templates</button>
        <input type="file" accept=".json,application/json" aria-label="Resource templates JSON file" hidden>
      </div>
      <p role="status" class="builder-hint"></p>`;
    const select = root.querySelector("select");
    const input = root.querySelector("input");
    const apply = root.querySelector("[data-apply]");
    const remove = root.querySelector("[data-delete]");
    const save = root.querySelector("[data-save]");
    const download = root.querySelector("[data-export]");
    const upload = root.querySelector("[type=file]");
    const details = root.querySelector("details");
    const status = root.querySelector("[role=status]");
    const confirm = confirmAction || (options => window.confirm(options.message));
    let rows = [];
    let raw;
    let corrupt = false;

    function draw(selected = "") {
      select.replaceChildren(new Option(rows.length ? "Choose a template" : "No templates saved", ""));
      for (const p of rows) {
        select.add(new Option(`${p.label} · ${p.cpu} vCPU · ${p.ram_mb} MiB · ${p.disk_gb} GiB`, p.label));
      }
      select.value = selected;
      select.disabled = !rows.length;
      download.disabled = !rows.length;
      apply.disabled = remove.disabled = !select.value;
    }

    function load() {
      try {
        raw = localStorage.getItem(key);
      } catch {
        root.textContent = "Resource templates require browser storage. You can still enter sizes manually.";
        root.classList.add("builder-hint");
        return;
      }
      try {
        rows = decode(raw);
        corrupt = false;
      } catch {
        rows = [];
        corrupt = true;
        status.textContent = "Saved templates could not be read. Saving a new template can replace the damaged list.";
      }
      draw();
    }

    function store(next, selected, message) {
      try {
        if (localStorage.getItem(key) !== raw) {
          status.textContent = "Templates changed in another tab. Review the updated list and try again.";
          load();
          return;
        }
        const encoded = JSON.stringify(next);
        localStorage.setItem(key, encoded);
        raw = encoded;
      } catch {
        status.textContent = "Browser storage is unavailable or full. No templates were changed.";
        return;
      }
      rows = next;
      corrupt = false;
      draw(selected);
      status.textContent = message;
      input.value = "";
      details.open = false;
      (select.disabled ? details.querySelector("summary") : select).focus();
    }

    select.addEventListener("change", () => {
      apply.disabled = remove.disabled = !select.value;
      status.textContent = "";
    });
    apply.addEventListener("click", () => {
      const item = rows.find(p => p.label === select.value);
      if (!item) return;
      if (!fits(form, item)) {
        status.textContent = "This template exceeds the current resource limits. No sizes were changed.";
        return;
      }
      applySizes(form, item);
      status.textContent = `Applied “${item.label}”. Review the sizes above.`;
    });
    download.addEventListener("click", () => {
      const file = new Blob([JSON.stringify(rows, null, 2)], { type: "application/json" });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(file);
      link.download = "vexa-resource-templates.json";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });
    root.querySelector("[data-import]").addEventListener("click", () => upload.click());
    upload.addEventListener("change", async () => {
      const file = upload.files[0];
      if (!file) return;
      upload.value = "";
      try {
        if (file.size > 24576) throw new Error();
        const next = decode(await file.text());
        if (!next.length) throw new Error();
        if (await confirm({
          title: "Import resource templates?",
          message: `Replace all saved templates in this browser with ${next.length} imported templates? Only names, vCPUs, memory and disk sizes will be kept. No VM will be changed.`,
          confirmLabel: "Import", danger: Boolean(rows.length || corrupt),
        })) store(next, next[0].label, "Templates imported. Review before applying.");
      } catch {
        status.textContent = "Choose a valid JSON export with 1–32 templates and a maximum size of 24 KiB.";
      }
    });
    remove.addEventListener("click", async () => {
      const label = select.value;
      if (label && await confirm({ title: "Delete template?", message: `Remove “${label}” from this browser?`, confirmLabel: "Delete" })) {
        store(rows.filter(p => p.label !== label), "", "Template deleted.");
      }
    });
    input.addEventListener("keydown", event => {
      if (event.key === "Enter" && !event.isComposing) {
        event.preventDefault();
        save.click();
      }
    });
    save.addEventListener("click", async () => {
      let item;
      try {
        item = profile(input.value, Object.fromEntries(fields.map(name => [name, form.elements[name].valueAsNumber])));
      } catch (error) {
        status.textContent = error.message;
        return;
      }
      if (!fits(form, item)) {
        status.textContent = "Choose sizes within the current resource limits before saving.";
        return;
      }
      const existing = rows.some(p => p.label === item.label);
      if (!existing && rows.length >= maxProfiles) {
        status.textContent = "Delete a template before saving another. The limit is 32 per browser.";
        return;
      }
      if ((existing || corrupt) && !await confirm({
        title: corrupt ? "Replace damaged templates?" : "Replace template?",
        message: corrupt ? "This will discard the unreadable list in this browser." : `Replace the saved sizes for “${item.label}”?`,
        confirmLabel: "Replace",
      })) return;
      store([...rows.filter(p => p.label !== item.label), item], item.label, "Template saved in this browser.");
    });
    load();
  }

  if (typeof module !== "undefined" && module.exports) module.exports = { profile, decode, fits, sizingLink, parseSizes, offerReuse };
  else {
    window.VexaResourceProfiles = { init, offerReuse };
    bindReuseButton();
  }
})();
