(() => {
  "use strict";

  const $ = selector => document.querySelector(selector);
  const GiB = 1024 ** 3;
  const MiB = 1024 ** 2;

  function resourcePatch(vm, request) {
    const current = {
      vcpus: vm.cpu,
      memory_mib: vm.ramTotal / MiB,
      disk_gib: vm.diskTotal / GiB,
      hostname: vm.hostname,
      network_limit_mbps: vm.portMbps || null,
      traffic_limit_bytes: vm.trafficLimit || 0,
    };
    return Object.fromEntries(Object.entries(request).filter(([key, value]) => current[key] !== value));
  }

  async function reviewResources(vm, body, confirm) {
    const quota = value => value ? (value / GiB) + " GiB" : "Unlimited";
    const speed = value => value ? value + " Mbit/s" : "Uncapped";
    const fields = [
      ["hostname", "Hostname", vm.hostname, String],
      ["vcpus", "Virtual CPUs", vm.cpu, String],
      ["memory_mib", "Memory", vm.ramTotal / MiB, value => value + " MiB"],
      ["disk_gib", "Disk", vm.diskTotal / GiB, value => value + " GiB"],
      ["network_limit_mbps", "Port speed", vm.portMbps, speed],
      ["traffic_limit_bytes", "Allowance", vm.trafficLimit, quota],
    ];
    const changes = fields.filter(([key]) => Object.hasOwn(body, key))
      .map(([key, label, previous, show]) => label + "   " + show(previous) + " → " + show(body[key]));
    if (!changes.length) throw new Error("No changes to apply.");
    if (body.vcpus || body.memory_mib) changes.push("A full shutdown and start may be required. A guest reboot alone may leave the old values in place.");
    if (body.disk_gib) changes.push("Disk expansion cannot be reversed. Verify your backup before proceeding.");
    if (body.traffic_limit_bytes && body.traffic_limit_bytes < vm.trafficUsed) changes.push("Current usage exceeds this allowance. Applying it will block network access.");
    return confirm({
      title: "Apply changes to " + vm.name + "?",
      message: changes.join("\n"),
      confirmLabel: "Apply changes",
      danger: Boolean(body.disk_gib || body.traffic_limit_bytes && body.traffic_limit_bytes < vm.trafficUsed),
    });
  }

  function bindNavigation(id) {
    const buttons = Array.from(document.querySelectorAll("[data-vm-tab]"));
    const panels = Array.from(document.querySelectorAll("[data-vm-panel]"));
    function select(button) {
      const key = button.dataset.vmTab;
      for (const item of buttons) {
        item.setAttribute("aria-selected", String(item === button));
        item.tabIndex = item === button ? 0 : -1;
      }
      for (const panel of panels) panel.classList.toggle("hidden", panel.dataset.vmPanel !== key);
      if (key === "network") window.VexaInterfaces?.refresh(id);
      const strip = button.parentElement;
      const delta = button.getBoundingClientRect().left - strip.getBoundingClientRect().left;
      if (delta < 0 || delta + button.offsetWidth > strip.clientWidth) {
        strip.scrollLeft += delta - strip.clientWidth / 2 + button.offsetWidth / 2;
      }
    }
    buttons.forEach((button, index) => {
      const key = button.dataset.vmTab;
      const panel = panels.find(item => item.dataset.vmPanel === key);
      button.id = "vm-tab-" + key;
      button.setAttribute("role", "tab");
      panel.id = "vm-panel-" + key;
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", button.id);
      panel.tabIndex = 0;
      button.setAttribute("aria-controls", panel.id);
      button.addEventListener("click", () => {
        select(button);
        history.replaceState(null, "", location.pathname + location.search + "#" + key);
      });
      button.addEventListener("keydown", event => {
        const step = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: buttons.length - 1 }[event.key];
        if (typeof step !== "number") return;
        event.preventDefault();
        const next = buttons[(step + buttons.length) % buttons.length];
        next.focus();
        next.click();
      });
    });
    const fromHash = () => select(buttons.find(item => item.dataset.vmTab === location.hash.slice(1)) || buttons[0]);
    fromHash();
    window.addEventListener("hashchange", fromHash);

    const opener = $("[data-vm-more]");
    const menu = $("#vm-more-menu");
    function toggle(open) {
      menu.classList.toggle("hidden", !open);
      opener.setAttribute("aria-expanded", String(open));
    }
    opener.addEventListener("click", () => toggle(menu.classList.contains("hidden")));
    document.addEventListener("click", event => {
      if (!opener.contains(event.target)) toggle(false);
    });
    opener.parentElement.addEventListener("focusout", event => {
      if (!opener.parentElement.contains(event.relatedTarget)) toggle(false);
    });
    document.addEventListener("keydown", event => {
      if (event.key === "Escape" && !menu.classList.contains("hidden")) {
        toggle(false);
        opener.focus();
      }
    });
  }

  function renderFacts(target, entries) {
    target.replaceChildren(...entries.map(([label, value, enabled]) => {
      const row = document.createElement("div");
      const key = document.createElement("dt");
      const setting = document.createElement("dd");
      key.textContent = label;
      setting.textContent = value ?? "—";
      if (enabled != null) setting.dataset.enabled = String(enabled);
      row.append(key, setting);
      return row;
    }));
  }

  function renderFeatures(vm, security) {
    const protection = vm.metadata?.disk_protection || {};
    const row = (label, on) => [label, on == null ? "Unavailable" : on ? "Enabled" : "Disabled", on];
    renderFacts($("#vm-features"), [
      ["Firmware", vm.firmware?.toUpperCase()],
      ["Machine", vm.machine_type],
      ["Guest Tools", vm.guest_tools?.connected ? "Connected" : vm.guest_tools?.enabled ? "Offline" : "Disabled", Boolean(vm.guest_tools?.connected)],
      row("Autostart", vm.autostart),
      row("Deletion lock", Boolean(protection.deletion_lock)),
      row("Snapshot before reinstall", Boolean(protection.snapshot_before_reinstall)),
      row("Customer maintenance", Boolean(vm.metadata?.maintenance?.enabled)),
      row("VM firewall policy", security?.firewall_enabled),
      row("Packet-flood policy", security?.ddos_enabled),
      ["Traffic policy", vm.trafficEnforcementError ? "Enforcement error" : vm.trafficBlocked ? "Blocked" : vm.trafficLimit ? "Metered" : "Unlimited"],
    ]);
    $("#vm-resource-form").elements.disk_gb.min = String(vm.diskTotal / GiB);
    const remove = $("[data-vm-delete]");
    remove.disabled = Boolean(protection.deletion_lock);
    remove.title = remove.disabled ? "Unlock deletion in Storage first." : "";
  }

  function graphConfig(group, samples, byteRate) {
    const options = { timestamps: samples.map(item => item.sampled_at), formatY: byteRate };
    if (group === "network" || group === "disk") {
      const network = group === "network";
      const series = [
        { label: network ? "Incoming" : "Read", values: samples.map(item => network ? item.network_rx_bps : item.disk_read_bps) },
        { label: network ? "Outgoing" : "Write", values: samples.map(item => network ? item.network_tx_bps : item.disk_write_bps) },
      ];
      return { series, options: { ...options, label: network ? "Network throughput" : "Disk throughput" } };
    }
    return {
      series: [
        { label: "CPU", values: samples.map(item => item.cpu_percent ?? item.cpu_pct) },
        { label: "Memory", values: samples.map(item => item.memory_pct ?? item.ram_pct ?? (item.memory_total_bytes ? 100 * item.memory_used_bytes / item.memory_total_bytes : null)) },
      ],
      options: { ...options, label: "CPU and memory usage", max: 100, formatY: value => Math.round(value) + "%" },
    };
  }

  function monitor({ id, api, renderChart, renderReadings, byteRate, dateTime }) {
    const range = $("#vm-metrics-range");
    const group = $("#vm-metrics-group");
    const chart = $("#vm-performance-chart");
    const caption = $("#vm-metrics-updated");
    const refresh = $("#refresh-vm-metrics");
    let latest = [];
    let revision = 0;
    function draw() {
      const { series, options } = graphConfig(group.value, latest, byteRate);
      renderChart(chart, series, options);
    }
    async function update() {
      const request = ++revision;
      const requestedRange = range.value;
      refresh.disabled = true;
      chart.setAttribute("aria-busy", "true");
      try {
        const response = await api("/api/v1/vms/" + encodeURIComponent(id) + "/metrics?range=" + requestedRange + "&limit=480", { timeoutMs: 15000 });
        if (request !== revision) return;
        latest = response?.items || response?.data?.items || [];
        draw();
        const sample = latest.at(-1);
        caption.textContent = sample ? "Last sample " + dateTime(sample.sampled_at) : "No samples for this range";
        renderReadings(sample);
      } catch (error) {
        if (request !== revision) return;
        latest = [];
        draw();
        caption.textContent = "Metrics unavailable. " + error.message;
        renderReadings(null);
      } finally {
        if (request === revision) {
          chart.removeAttribute("aria-busy");
          refresh.disabled = false;
        }
      }
    }
    group.addEventListener("change", draw);
    range.addEventListener("change", update);
    refresh.addEventListener("click", update);
    window.setInterval(() => {
      if (!document.hidden && !refresh.disabled && !$("#vm-panel-overview").classList.contains("hidden")) update();
    }, 30000);
    return { update };
  }

  window.VexaDetails = { bindNavigation, renderFeatures, renderFacts, graphConfig, monitor, resourcePatch, reviewResources };
})();
