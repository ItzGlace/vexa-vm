(() => {
  "use strict";

  const controls = document.getElementById("create-interfaces");
  const diagnostics = document.getElementById("vm-interfaces-diagnostics");
  const form = controls?.closest("form");
  const labels = { virtio: "VirtIO", e1000e: "Intel E1000E", rtl8139: "Realtek RTL8139" };
  let capabilities;
  let currentRequest = 0;

  function element(tag, className, text) {
    const child = document.createElement(tag);
    child.className = className;
    if (text != null) child.textContent = text;
    return child;
  }

  function button(label, action) {
    const child = element("button", "btn-secondary", label);
    child.type = "button";
    child.addEventListener("click", action);
    return child;
  }

  function retry(root, error, action) {
    const message = error.status === 403 ? "You do not have permission to view these interfaces." :
      error.message || "Interface data is unavailable.";
    const alert = element("p", "text-sm text-rose-300 break-words", message);
    alert.setAttribute("role", "alert");
    root.replaceChildren(alert, button("Retry", action));
  }

  function field(parent, title, properties, options) {
    const label = element("label", "min-w-0");
    const input = element(options ? "select" : "input", "field w-full");
    Object.assign(input, properties);
    if (options) {
      for (const [value, text] of options) input.add(new Option(text, value));
    }
    label.append(element("span", "label", title), input);
    parent.append(label);
    return input;
  }

  const privateRows = () => [...controls.querySelectorAll("[data-private-nic]")];
  const fieldValue = name => form?.elements.namedItem(name)?.value?.trim() || "";
  const bridge = () => capabilities.bridges.find(item => item.name === fieldValue("bridge"));
  const queueMax = () => Math.min(8, capabilities.max_queues, Number(fieldValue("cpu") || fieldValue("vcpus") || 1));
  const rateMax = () => Math.min(1000000, Number(fieldValue("port_limit_mbps") || 1000000));
  const advanced = name => controls.querySelector("#nic-" + name);

  function updateBounds() {
    const virtio = advanced("model").value === "virtio";
    const queues = advanced("queues");
    queues.disabled = !virtio;
    queues.max = queueMax();
    queues.placeholder = virtio ? `Auto · ${queues.max}` : "VirtIO only";
    const selected = bridge();
    const mtu = advanced("mtu");
    mtu.max = Math.min(9000, selected?.mtu || 0);
    mtu.disabled = Number(mtu.max) < 1280 && !mtu.value;
    mtu.placeholder = mtu.disabled ? "Select a bridge" : `Up to ${mtu.max}`;
    const vlan = advanced("vlan");
    vlan.disabled = !selected?.vlan && !vlan.value;
    vlan.placeholder = selected?.vlan ? "Untagged" : "Unavailable";
    for (const name of ["download_mbps", "upload_mbps"]) advanced(name).max = rateMax();
  }

  function renderControls() {
    const { bridges, private_networks: networks, models, simulated } = capabilities;
    const list = document.getElementById("create-bridges");
    if (list) {
      for (const item of bridges) {
        if (![...list.options].some(option => option.value === item.name)) {
          list.append(new Option(`MTU ${item.mtu}${item.vlan ? " · VLAN" : ""}`, item.name));
        }
      }
    }
    const fields = element("div", "grid gap-3 sm:grid-cols-2 lg:grid-cols-3");
    const model = field(fields, "Adapter model", { id: "nic-model" },
      models.filter(value => Object.hasOwn(labels, value)).map(value => [value, labels[value]]));
    model.value = models.includes("virtio") ? "virtio" : models[0];
    const numeric = (name, title, min, max, placeholder = "") =>
      field(fields, title, { id: "nic-" + name, type: "number", inputMode: "numeric", min, max, step: 1, placeholder });
    numeric("queues", "VirtIO queues", 1, queueMax());
    numeric("mtu", "MTU (bytes)", 1280, 9000);
    numeric("vlan", "VLAN ID", 1, 4094);
    numeric("download_mbps", "Download (Mbit/s)", 1, rateMax(), "Port speed");
    numeric("upload_mbps", "Upload (Mbit/s)", 1, rateMax(), "Port speed");
    const help = element("p", "text-xs text-slate-500",
      "Automatic queues follow the vCPU count. Select a compatible bridge for a custom MTU or VLAN.");
    const heading = element("div", "flex flex-wrap items-center justify-between gap-2 pt-2");
    heading.append(element("h3", "text-sm", "Isolated adapters"));
    const hint = element("p", "text-xs text-slate-500", networks.length
      ? "Configure each private IPv4 address inside the guest. Turn off Start with the node so Vexa can apply the firewall first."
      : "No eligible isolated networks on this node.");
    const rows = element("div", "space-y-2");
    if (networks.length) {
      const add = button("Add adapter", () => {
        const used = privateRows().map(item => item.querySelector("select").value);
        const row = element("div", "grid items-end gap-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]");
        row.dataset.privateNic = "";
        const network = field(row, "Isolated network", {}, networks.map(value => [value, value]));
        network.value = networks.find(name => !used.includes(name)) || "";
        field(row, "Private IPv4", { type: "text", required: true, placeholder: "10.0.0.10", maxLength: 15 });
        row.append(button("Remove", () => {
          row.remove();
          add.disabled = false;
          add.focus();
        }));
        rows.append(row);
        add.disabled = privateRows().length >= Math.min(networks.length, 3);
        network.focus();
      });
      heading.append(add);
    }
    controls.replaceChildren(fields, help, heading, hint, rows);
    if (simulated) controls.prepend(element("span", "badge", "Mock networking"));
    controls.classList.add("space-y-3");
    form.addEventListener("input", updateBounds);
    form.addEventListener("change", updateBounds);
    updateBounds();
  }

  async function loadOptions() {
    controls.textContent = "Checking available interfaces…";
    try {
      const data = await window.VexaPanel.api("/api/v1/network/interface-options", { timeoutMs: 15000 });
      if (!Array.isArray(data?.bridges) || !Array.isArray(data.private_networks) ||
          !data.models?.some(model => Object.hasOwn(labels, model)) || !Number.isInteger(data.max_queues)) {
        throw new Error("Interface capabilities unavailable.");
      }
      capabilities = data;
      renderControls();
    } catch (error) {
      capabilities = null;
      retry(controls, error, loadOptions);
      controls.append(element("p", "text-xs text-slate-500", "You can continue with the default adapter."));
    }
  }

  function privateIPv4(address) {
    const parts = address.split(".");
    if (parts.length !== 4 || !parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) < 256)) return false;
    const [a, b] = parts.map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }

  function read() {
    if (!capabilities) return {};
    updateBounds();
    const result = { model: advanced("model").value };
    if (!capabilities.models.includes(result.model)) throw new Error("Choose a supported network adapter.");
    for (const name of ["queues", "mtu", "vlan", "download_mbps", "upload_mbps"]) {
      const input = advanced(name);
      if (input.disabled || (!input.value && !input.validity.badInput)) continue;
      if ((name === "vlan" && !bridge()?.vlan) || (name === "mtu" && !bridge())) {
        throw new Error("Select a compatible bridge or clear the MTU and VLAN fields.");
      }
      if (!input.validity.valid || !Number.isSafeInteger(input.valueAsNumber)) {
        throw new Error(`${input.labels[0].textContent} must be a whole number from ${input.min} to ${input.max}.`);
      }
      result[name] = input.valueAsNumber;
    }
    const used = new Set();
    const isolated = privateRows().map(row => {
      const network = row.querySelector("select").value;
      const address = row.querySelector("input").value.trim();
      if (used.has(network) || !capabilities.private_networks.includes(network)) {
        throw new Error("Choose a different isolated network for each adapter.");
      }
      if (!privateIPv4(address)) throw new Error("Enter a private IPv4 address without the prefix length.");
      used.add(network);
      return { network, address };
    });
    if (isolated.length) {
      if (form.elements.namedItem("autostart")?.checked) throw new Error("Turn off Start with the node before adding isolated adapters.");
      if (new Set(isolated.map(nic => nic.address)).size !== isolated.length) throw new Error("Use distinct private IPv4 addresses.");
      result.private = isolated;
    }
    return result;
  }

  function summary() {
    const item = read();
    const parts = [labels[item.model] || "Default adapter"];
    if (item.model === "virtio") parts.push(`${item.queues || "Auto"} queues`);
    if (item.mtu) parts.push("MTU " + item.mtu);
    if (item.vlan) parts.push("VLAN " + item.vlan);
    if (item.download_mbps) parts.push(`↓ ${item.download_mbps} Mbit/s`);
    if (item.upload_mbps) parts.push(`↑ ${item.upload_mbps} Mbit/s`);
    for (const nic of item.private || []) parts.push(`${nic.network} (${nic.address})`);
    return parts.join(" · ");
  }

  function bytes(value) {
    if (!Number.isFinite(value)) return "—";
    const unit = Math.min(5, Math.floor(Math.log(Math.max(1, value)) / Math.log(1024)));
    return (value / 1024 ** unit).toLocaleString(undefined, { maximumFractionDigits: 2 }) +
      " " + ["B", "KiB", "MiB", "GiB", "TiB", "PiB"][unit];
  }

  function renderDiagnostics(data, id) {
    const heading = element("div", "flex items-center justify-between gap-2");
    heading.append(element("h3", "text-sm", "Interface diagnostics"), button("Refresh", () => refresh(id)));
    diagnostics.replaceChildren(heading);
    const note = data.simulated ? "Mock networking" : data.active ? "Live domain counters" : "Inactive domain";
    diagnostics.append(element("p", "mt-1 text-xs text-slate-500", `${note} · RX and TX are guest counters. A dash indicates unavailable data.`));
    if (!data.interfaces.length) {
      diagnostics.append(element("p", "mt-3 text-sm", "No interfaces attached."));
      return;
    }
    for (const nic of data.interfaces) {
      const block = element("section", "mt-3 border-t border-white/10 pt-3");
      const title = element("div", "flex flex-wrap items-center gap-2 break-all");
      const up = nic.link_up;
      title.append(element("strong", "text-sm", nic.target || nic.mac || "Adapter"),
        element("span", up === true ? "badge text-emerald-300" : "badge",
          up == null ? "Link unknown" : up ? "Link up" : "Link down"));
      const details = [nic.source, nic.model, nic.target && nic.mac, nic.private_address,
        nic.queues && `${nic.queues} queues`, nic.vlan && `VLAN ${nic.vlan}`, nic.mtu && `MTU ${nic.mtu}`];
      block.append(title, element("p", "my-2 text-xs text-slate-500 break-all", details.filter(Boolean).join(" · ")));
      const stats = element("dl", "grid grid-cols-2 gap-2 text-xs sm:grid-cols-4");
      for (const [key, direction, rate] of [["rx", "RX", nic.download_mbps], ["tx", "TX", nic.upload_mbps]]) {
        for (const [label, value] of [["total", bytes(nic[key + "_bytes"])], ["errors", nic[key + "_errors"]],
          ["drops", nic[key + "_drops"]], ["limit", rate == null ? "—" : `${rate} Mbit/s`]]) {
          const group = element("div", "min-w-0");
          group.append(element("dt", "text-slate-500", direction + " " + label),
            element("dd", "font-mono break-words", value ?? "—"));
          stats.append(group);
        }
      }
      block.append(stats);
      diagnostics.append(block);
    }
  }

  async function refresh(id) {
    if (!diagnostics || !id) return;
    const request = ++currentRequest;
    diagnostics.textContent = "Reading interface counters…";
    diagnostics.setAttribute("aria-busy", "true");
    try {
      const result = await window.VexaPanel.api(`/api/v1/vms/${encodeURIComponent(id)}/interfaces`, { timeoutMs: 15000 });
      if (currentRequest === request) renderDiagnostics(result, id);
    } catch (error) {
      if (currentRequest === request) retry(diagnostics, error, () => refresh(id));
    } finally {
      if (currentRequest === request) diagnostics.removeAttribute("aria-busy");
    }
  }

  window.VexaInterfaces = Object.freeze({ read, summary, refresh });
  if (controls && form) {
    if (window.VexaPanel) loadOptions();
    else document.addEventListener("DOMContentLoaded", loadOptions, { once: true });
  }
})();
