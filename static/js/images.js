// Presets only prefill the existing authenticated image import workflow.
// The API independently validates the URL, checksum and driver selection.
(() => {
  "use strict";
  const root = document.querySelector("[data-image-presets]");
  if (!root) return;
  const form = root.closest("form");
  const field = (name) => form.elements.namedItem(name);
  const source = (value) => form.querySelector('[name="source_type"][value="' + value + '"]');
  root.innerHTML = `
    <label class="mt-4 block"><span class="label">Installation template</span>
      <select class="field" name="template_id"><option value="">Custom image or ISO</option></select>
    </label>
    <div class="mt-2 text-xs leading-5 text-slate-400" aria-live="polite" data-template-info></div>
    <div class="mt-3 grid gap-3 sm:grid-cols-2" data-windows-options hidden>
      <label><span class="label">Windows setup</span><select class="field" name="driver_image_id">
        <option value="">Manual installation</option></select></label>
      <label><span class="label">Windows image index</span>
        <input class="field" name="windows_image_index" type="number" required min="1" max="64"
          disabled placeholder="From install.wim or install.esd"></label>
      <p class="text-xs leading-5 text-slate-400 sm:col-span-2" data-driver-info></p>
    </div>`;
  const picker = field("template_id");
  const driver = field("driver_image_id");
  const index = field("windows_image_index");
  const info = root.querySelector("[data-template-info]");
  const windows = root.querySelector("[data-windows-options]");
  let templates = [];

  function selectMode(preset) {
    const automatic = Boolean(preset?.driver && driver.value);
    index.disabled = !automatic;
    if (!automatic) index.value = "";
    const mode = field("provisioning_mode");
    mode.value = automatic ? "automatic" : preset?.cloud_init || !preset ? "cloud-init" : "manual";
    for (const option of mode.options) option.disabled = Boolean(preset && !option.selected);
  }

  function choose(preset) {
    const pinned = Boolean(preset?.sha256);
    const remote = !preset || Boolean(preset.url);
    info.replaceChildren();
    if (preset) {
      const link = document.createElement("a");
      link.href = preset.source;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.className = "text-orbit-300 underline";
      link.textContent = pinned ? "Check publisher metadata" : "Get official media";
      info.append(
        pinned ? "Pinned x86_64 release. Vexa verifies SHA-256 before use. " :
          "Upload an x86_64 ISO or choose a local copy. Enter a trusted SHA-256. ",
        preset.note ? preset.note + " " : "", link
      );
    }
    field("name").value = preset?.name || "";
    field("slug").value = preset?.id || "";
    field("os_family").value = preset?.os_family || "";
    field("os_family").readOnly = Boolean(preset);
    field("architecture").value = "x86_64";
    field("guest_tools_provisioner").value = preset?.cloud_init ? "cloud-init" : "";
    for (const key of ["architecture", "guest_tools_provisioner"]) {
      for (const option of field(key).options) option.disabled = Boolean(preset && !option.selected);
    }
    for (const key of ["uefi", "guest_agent", "signed_virtio_serial_driver"]) {
      field(key).checked = key === "uefi" && Boolean(preset?.driver);
      field(key).disabled = Boolean(preset);
    }
    field("url").value = preset?.url || "";
    field("url").readOnly = pinned;
    field("sha256").value = preset?.sha256 || "";
    field("sha256").readOnly = pinned;
    field("path").value = "";
    field("file").value = "";
    source("url").disabled = !remote;
    const selected = source(remote ? "url" : "upload");
    selected.checked = true;
    selected.dispatchEvent(new Event("change", { bubbles: true }));
    field("sha256").required = true;
    driver.value = "";
    driver.disabled = !preset?.driver;
    windows.hidden = !preset?.driver;
    windows.classList.toggle("hidden", windows.hidden);
    root.querySelector("[data-driver-info]").textContent = driver.options.length > 1
      ? "Select a verified driver disc for unattended setup. Check the " + preset?.driver +
        " driver directory and use the index of the edition you are licensed to install."
      : "Import the VirtIO Windows driver ISO template first to enable unattended setup.";
    selectMode(preset);
  }

  const current = () => templates.find((item) => item.id === picker.value);
  picker.addEventListener("change", () => choose(current()));
  driver.addEventListener("change", () => selectMode(current()));
  form.addEventListener("reset", () => queueMicrotask(() => choose(null)));
  windows.classList.add("hidden");
  driver.disabled = true;
  window.VexaImagePresets = {
    load(items, images) {
      const previous = picker.value;
      const previousDriver = driver.value;
      templates = items;
      picker.replaceChildren(new Option("Custom image or ISO", ""));
      for (const item of templates) {
        const kind = item.cloud_init ? "Cloud-init" : "ISO";
        picker.add(new Option(item.name + " · " + kind, item.id));
      }
      driver.replaceChildren(new Option("Manual installation", ""));
      for (const image of images) {
        if (image.os_family === "virtio-win" && image.available && image.architecture === "x86_64") {
          driver.add(new Option("Unattended · " + image.name, image.id));
        }
      }
      picker.value = previous;
      driver.value = previousDriver;
      if (previous && !current()) choose(null);
      else if (previousDriver && !driver.value) selectMode(current());
    },
  };
})();
