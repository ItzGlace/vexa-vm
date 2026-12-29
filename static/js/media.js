(() => {
  "use strict";

  function element(tag, classes, text) {
    const node = document.createElement(tag);
    node.className = classes;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function button(label, handler) {
    const node = element("button", "btn-secondary", label);
    node.type = "button";
    node.addEventListener("click", handler);
    return node;
  }

  function init({ id, api, confirmAction, toast, loadVmDetail }) {
    const root = document.getElementById("vm-media");
    if (!root || !id) return;
    const vmPath = "/api/v1/vms/" + encodeURIComponent(id);
    const mediaPath = vmPath + "/media";
    const heading = element("header", "flex flex-wrap items-center justify-between gap-3");
    const status = element("p", "mt-2 text-xs leading-5 text-slate-400");
    status.setAttribute("role", "status");
    const controls = element("fieldset", "min-w-0 space-y-3 mt-3");
    const refresh = button("Refresh", reload);
    heading.append(element("h2", "", "Optical drives & startup"), refresh);
    root.classList.add("panel", "p-4");
    root.replaceChildren(heading, status, controls);

    let busy = false;
    function loading(value) {
      busy = value;
      refresh.disabled = controls.disabled = value;
      root.setAttribute("aria-busy", String(value));
    }

    async function reload() {
      if (busy) return;
      loading(true);
      status.textContent = "Checking persistent drives…";
      try {
        const data = await api(mediaPath);
        render(data);
      } catch (error) {
        controls.replaceChildren();
        status.textContent = error.message || "Could not read optical drives. Refresh to retry.";
      } finally {
        loading(false);
      }
    }

    async function change(data, drive, selected) {
      const title = selected ? "Mount " + selected.name + "?" : "Eject this disc?";
      const label = selected ? "Mount ISO" : "Eject";
      const old = data.images.find(image => image.id === drive.image_id);
      const approved = await confirmAction({
        title, confirmLabel: label, danger: Boolean(old),
        message: data.name + " · " + drive.target + " · " + (old?.name || "Empty") +
          " → " + (selected?.name || "Empty") + ". Applies on the next start. Boot order stays unchanged.",
        phrase: old ? data.name : ""
      });
      if (!approved || busy) return;
      loading(true);
      status.textContent = selected ? "Verifying the ISO checksum and mounting…" : "Ejecting disc…";
      try {
        await api(mediaPath, { method: "PUT", body: {
          target: drive.target, image_id: selected?.id || null,
          expected_image_id: drive.image_id, confirmation: data.name
        } });
        toast(selected ? "ISO mounted" : "Disc ejected", "success");
      } catch (error) {
        toast(error.message, "error", error.requestId);
      } finally {
        loading(false);
        await reload();
      }
    }

    function render(data) {
      controls.replaceChildren();
      status.textContent = data.busy ? "Wait for pending operations to finish, then refresh." :
        !data.stopped ? "Shut down the VM to change its optical drives." :
        !data.can_change ? "Media changes require reinstall and image library permissions." :
        "Verified installer and VirtIO driver ISOs are mounted read-only on the next start.";
      for (const drive of data.drives) {
        const row = element("div", "grid gap-2 items-center sm:grid-cols-[7rem_minmax(0,1fr)_auto]");
        const label = element("label", "text-sm font-medium", drive.target + (drive.present ? "" : " · New"));
        row.append(label);
        if (drive.protected) {
          row.append(element("span", "text-sm text-slate-400", "Protected provisioning or external media"));
        } else {
          const select = element("select", "field min-w-0");
          label.htmlFor = select.id = "optical-" + drive.target;
          select.add(new Option("Empty", ""));
          for (const image of data.images) select.add(new Option(image.name, image.id));
          select.value = drive.image_id || "";
          select.disabled = !data.can_change || !data.images.length;
          const apply = button("Mount ISO", () => {
            const selected = data.images.find(image => image.id === select.value);
            if (select.value && !selected) return;
            change(data, drive, selected);
          });
          const update = () => {
            apply.textContent = select.value || !drive.image_id ? "Mount ISO" : "Eject";
            apply.disabled = select.disabled || select.value === (drive.image_id || "");
          };
          select.addEventListener("change", update);
          update();
          row.append(select, apply);
        }
        controls.append(row);
      }
      if (!data.drives.length) controls.append(element("p", "text-sm", "No available SATA optical drives."));
      if (!data.images.length && data.can_change) {
        const link = element("a", "block text-sm underline", "Upload or verify an ISO in the library");
        link.href = "/isos";
        controls.append(link);
      }
      const startup = element("label", "flex items-center gap-3 pt-2 text-sm");
      const toggle = element("input", "h-4 w-4");
      toggle.type = "checkbox";
      toggle.checked = data.autostart;
      toggle.disabled = !data.can_autostart;
      toggle.addEventListener("change", async () => {
        const enabled = toggle.checked;
        toggle.checked = data.autostart;
        if (busy || !await confirmAction({
          title: (enabled ? "Enable" : "Disable") + " automatic start?",
          message: data.name + (enabled ? " will start when libvirt starts." : " will require a manual start after a host restart."),
          confirmLabel: "Apply", danger: false
        })) return;
        loading(true);
        try {
          await api(vmPath, { method: "PATCH", body: { autostart: enabled } });
          toast("Startup policy updated", "success");
          await loadVmDetail();
        } catch (error) {
          toast(error.message, "error", error.requestId);
        } finally {
          loading(false);
          await reload();
        }
      });
      startup.append(toggle, document.createTextNode("Start this VM when libvirt starts"));
      controls.append(startup);
    }

    // Avoid probing libvirt on every VM overview visit. Refresh on tab entry.
    const tab = root.closest("[data-vm-panel]");
    if (tab) {
      const visible = () => {
        if (!tab.classList.contains("hidden") && !tab.hidden) reload();
      };
      new MutationObserver(visible).observe(tab, { attributes: true, attributeFilter: ["class", "hidden"] });
      visible();
    } else {
      reload();
    }
  }
  window.VexaMedia = Object.freeze({ init });
})();
