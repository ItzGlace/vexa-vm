/* Typed creation-only options. Host capabilities gate controls here and the
   API validates the resulting definition immediately before reservation. */
(() => {
  "use strict";
  const byId = id => document.getElementById(id);
  const controls = new Map();
  let form, caps, image;
  const value = key => controls.get(key).input.value;
  const enabled = key => !controls.get(key).input.disabled;
  function field(section, key, title, kind, hint = "") {
    const label = document.createElement("label");
    const input = document.createElement(Array.isArray(kind) ? "select" : "input");
    input.id = "hardware-" + key;
    input.className = "field";
    const caption = document.createElement("span");
    caption.className = "label";
    caption.textContent = title;
    const note = document.createElement("small");
    note.className = "builder-hint";
    note.id = input.id + "-help";
    note.textContent = hint;
    input.setAttribute("aria-describedby", note.id);
    if (typeof kind === "boolean") {
      label.className = "builder-check";
      input.type = "checkbox";
      input.className = "";
      input.checked = kind;
      caption.className = "";
      caption.append(note);
      label.append(input, caption);
    } else {
      if (Array.isArray(kind)) {
        for (const entry of kind) {
          const [id, text] = Array.isArray(entry) ? entry : [entry, entry];
          input.add(new Option(text, id));
        }
      } else if (kind === "list") {
        input.type = "text";
        input.maxLength = 4096;
        input.placeholder = "Comma-separated IDs";
      } else {
        input.type = "number";
        input.min = String(kind.min || 1);
        input.max = String(kind.max);
        input.placeholder = kind.placeholder || "Automatic";
      }
      label.append(caption, input, note);
    }
    byId("hardware-" + section).append(label);
    controls.set(key, { input, title, note, hint });
    return input;
  }

  function gate(key, reason = "", help) {
    const {input, note, hint} = controls.get(key);
    input.disabled = Boolean(reason);
    note.textContent = reason || help || hint;
    input.title = note.textContent;
  }

  function sync() {
    if (!form || !caps) return;
    const cpu = Number(form.elements.cpu.value);
    const ram = Number(form.elements.ram_mb.value);
    const q35 = form.elements.machine_type.value === "q35";
    const uefi = firmware() === "uefi";
    const virtio = value("disk_bus") === "virtio";
    const windows = /windows/i.test(image?.os_family || "");
    const appliance = /routeros/i.test(image?.os_family || "") || image?.metadata?.preconfigured_appliance;
    const queues = Math.min(caps.max_disk_queues || 0, cpu);
    const topology = ["sockets","cores","threads"].map(key => Number(value(key)));
    const fixed = topology.some(Boolean);
    byId("hardware-topology-note").textContent = fixed
      ? "Sockets × cores × threads = " + topology.reduce((n, x) => n * x) + " of " + cpu + " vCPUs"
      : "Leave all three blank for automatic topology.";
    const hotplug = byId("hardware-hotplug_max");
    hotplug.min = String(cpu + 1);
    gate("hotplug_max", fixed || value("pins") ? "Remove fixed topology and pins to add empty slots." :
      cpu >= Number(hotplug.max) ? "Host CPU slot limit reached." : "");
    byId("hardware-cpu_percent").max = String(cpu * 100);
    byId("hardware-disk_queues").max = String(queues);
    byId("hardware-disk_queues").placeholder = queues ? "Automatic · " + Math.min(8,queues) : "Unavailable";
    gate("nested", !caps.nested_feature ? "Nested KVM is unavailable on this host." :
      value("cpu_model") !== "host-passthrough" ? "Requires host-passthrough." : "");
    gate("hyperv", !caps.hyperv ? "Unsupported by this host." : !windows ? "Choose a Windows image." : "");
    gate("hugepages", !caps.hugepages_free_mib || caps.hugepages_free_mib < ram ?
      "Not enough free 2 MiB huge pages." : "", caps.hugepages_free_mib + " MiB available.");
    gate("numa_nodes", !caps.numa_nodes?.length ? "No NUMA nodes reported." : "");
    gate("secure_boot", !caps.uefi || !caps.secure_boot ? "Signed UEFI firmware unavailable." :
      !(q35 && uefi) ? "Requires UEFI and Q35." : "");
    gate("tpm2", !caps.tpm2 ? "Software TPM unavailable." : !q35 ? "Requires Q35." : "");
    gate("disk_queues", !virtio ? "Requires VirtIO." :
      !queues || !caps.disk_multiqueue ? "Disk multiqueue unavailable." : "", "Manual limit · " + queues);
    gate("ssd", !caps.ssd ? "Requires libvirt 7.3 or later." : virtio ? "Requires SATA or SCSI." : "");
    gate("io_thread", !caps.iothreads ? "Unsupported by this host." : !virtio ? "Requires VirtIO." : "");
    gate("guest_agent", appliance ? "Required by this appliance." : "");
    if (appliance) byId("hardware-guest_agent").checked = true;
    for (const {input} of controls.values()) {
      if (input.type === "checkbox" && input.disabled && input.id !== "hardware-guest_agent") input.checked = false;
    }
  }

  function init(root, capabilities) {
    form = root;
    caps = capabilities;
    if (!caps?.cpu_models?.length) {
      caps = null;
      byId("hardware-note").textContent = "Could not verify host capabilities. Advanced options are unavailable. The server will apply the standard hardware profile.";
      byId("create-capabilities").textContent = "Host features unavailable";
      for (const group of form.querySelectorAll("#hardware-security, [data-create-step='3'] > .builder-group")) {
        if (group.id === "hardware-security") group.previousElementSibling.hidden = true;
        group.hidden = true;
      }
      return;
    }
    byId("hardware-note").textContent = (caps.mock ? "Simulated host. " : "") +
      "These settings apply to a new VM. Changing the machine type, boot devices or CPU layout later requires a powered-off guest.";
    const max = Math.min(Number(caps.max_vcpus), 512);
    form.elements.cpu.max = String(Math.min(Number(form.elements.cpu.max), max));
    form.elements.firmware.querySelector('[value="uefi"]').disabled = !caps.uefi;
    field("boot","boot_order","Boot priority",[
      ["disk","Disk, then optical"],["cdrom","Optical, then disk"],["network","Network, disk, optical"]
    ], "Keep disk first for unattended installations.");
    field("boot","boot_menu","Boot menu",false,"Show a firmware boot-device prompt.");
    field("security","secure_boot","Secure Boot",false,"Require signed boot components.");
    field("security","tpm2","Virtual TPM 2.0",false,"Add a software TPM for compatible guests.");
    const models = field("primary","cpu_model","CPU model",caps.cpu_models);
    if (caps.cpu_models.includes("host-passthrough")) models.value = "host-passthrough";
    field("primary","disk_bus","Disk bus",[["virtio","VirtIO"],["sata","SATA"],["scsi","SCSI"]]);
    field("topology","sockets","Sockets",{max});
    field("topology","cores","Cores per socket",{max});
    field("topology","threads","Threads per core",{max});
    field("cpu","cpu_shares","CPU shares",{min:2,max:262144},"Relative weight during contention.");
    field("cpu","cpu_percent","Total CPU limit (%)",{max:max*100},"100% equals one logical CPU.");
    const ids = caps.online_cpus || [];
    field("cpu","affinity","CPU affinity","list","Online host CPUs · " + ids.join(", "));
    field("cpu","pins","vCPU pinning","list","One host CPU ID per vCPU, in vCPU order.");
    field("cpu","hotplug_max","Maximum CPU slots",{max},"Future slots are not reserved capacity.");
    field("cpu","nested","Nested virtualization",false,"Expose the KVM virtualization extension.");
    field("cpu","hyperv","Hyper-V enlightenments",false,"Enable Windows virtualization optimizations.");
    field("memory","balloon","Memory ballooning",true,"Provide a VirtIO balloon device for memory management.");
    field("memory","hugepages","Huge pages",false);
    field("memory","numa_nodes","NUMA memory binding","list","Strict allocation on nodes · " + (caps.numa_nodes || []).join(", "));
    field("storage","disk_cache","Disk cache",["none","writethrough","writeback","directsync"]);
    field("storage","disk_queues","VirtIO disk queues",{max:caps.max_disk_queues});
    field("storage","disk_iops","IOPS limit",{max:10000000,placeholder:"Unlimited"});
    field("storage","disk_mib_s","Throughput (MiB/s)",{max:1048576,placeholder:"Unlimited"});
    field("storage","discard","TRIM / discard",true,"Return unused blocks to backing storage.");
    field("storage","ssd","SSD emulation",false,"Present storage as non-rotational.");
    field("storage","io_thread","Dedicated I/O thread",false,"Separate disk I/O from the emulator thread.");
    field("advanced","guest_agent","QEMU guest agent channel",true,"Requires the agent inside the guest.");
    field("advanced","serial","Serial console",true,"Expose a serial device to the guest.");
    field("advanced","crash_policy","After guest crash",[["restart","Restart"],["destroy","Power off"],["preserve","Preserve state"]]);
    const title = document.createElement("p");
    title.textContent = caps.mock ? "Host features · mock" : "Host features";
    const dl = document.createElement("dl");
    for (const [label, supported] of [["UEFI",caps.uefi],["Secure Boot",caps.secure_boot],["TPM 2.0",caps.tpm2],
      ["Nested KVM",caps.nested_feature],["Disk multiqueue",caps.disk_multiqueue],["I/O threads",caps.iothreads]]) {
      const div = document.createElement("div");
      const dt = document.createElement("dt"), dd = document.createElement("dd");
      dt.textContent = label;
      dd.textContent = supported ? "Available" : "Unavailable";
      dd.dataset.supported = String(Boolean(supported));
      div.append(dt,dd);
      dl.append(div);
    }
    byId("create-capabilities").replaceChildren(title,dl);
    form.addEventListener("change",sync);
    form.addEventListener("input",sync);
    sync();
  }

  function firmware() {
    return form.elements.firmware.value === "auto" ? (image?.uefi ? "uefi" : "bios") : form.elements.firmware.value;
  }
  function setImage(selected) {
    image = selected;
    if (!form) return;
    const windows = /windows/i.test(selected?.os_family || "");
    const guidance = windows ? " Manual Windows setup can use SATA without VirtIO storage drivers. Windows 11 needs UEFI, TPM 2.0, Secure Boot support, 2+ vCPUs, 4 GiB RAM and 64 GiB storage." : "";
    byId("create-image-note").textContent = selected ? "Image default · " + (selected.uefi ? "UEFI" : "Legacy BIOS") + "." + guidance : "";
    sync();
  }
  function list(raw, hostIds, title, duplicates = false) {
    if (!raw.trim()) return [];
    const ids = raw.split(",").map(s => s.trim());
    if (ids.some(x => !/^\d+$/.test(x) || !hostIds.includes(Number(x)))) throw Error(title + " must use available host IDs.");
    const values = ids.map(Number);
    if (!duplicates && values.length !== new Set(values).size) throw Error(title + " contains a duplicate ID.");
    return values;
  }
  function read() {
    if (!caps) return {};
    sync();
    const options = {};
    for (const [key, {input,title}] of controls) {
      if (!enabled(key)) continue;
      if (input.type === "checkbox") options[key] = input.checked;
      else if (input.type === "number") {
        if (input.value !== "") options[key] = Number(input.value);
      } else if (input.type === "text") {
        options[key] = list(input.value, key === "numa_nodes" ? caps.numa_nodes : caps.online_cpus, title, key === "pins");
      } else options[key] = input.value;
    }
    const cpu = Number(form.elements.cpu.value);
    if ((options.sockets || options.cores || options.threads) && options.sockets * options.cores * options.threads !== cpu)
      throw Error("Enter all three topology values so sockets × cores × threads equals the vCPU count.");
    if (options.pins.length && (options.pins.length !== cpu || options.pins.some(id => options.affinity.length && !options.affinity.includes(id))))
      throw Error("Pin one online host CPU per vCPU within the selected affinity.");
    if (options.disk_bus === "scsi" && /windows/i.test(image?.os_family || "") && !String(image?.mode).startsWith("manual"))
      throw Error("Choose SATA or VirtIO for unattended Windows.");
    return options;
  }
  function summary() {
    const rows = [["Firmware", firmware().toUpperCase() + " · " + form.elements.machine_type.value]];
    if (!caps) return rows.concat([["Hardware","Node standard profile"]]);
    const values = read();
    const on = [], off = [];
    for (const [key, {input,title}] of controls) {
      if (key === "guest_agent" && input.disabled) { on.push(title); continue; }
      if (!(key in values)) continue;
      if (typeof values[key] === "boolean") (values[key] ? on : off).push(title);
      else if (Array.isArray(values[key])) {
        if (values[key].length) rows.push([title,values[key].join(", ")]);
      } else rows.push([title,input.selectedOptions?.[0]?.textContent || values[key]]);
    }
    if (enabled("disk_queues") && !values.disk_queues) rows.push(["VirtIO disk queues",byId("hardware-disk_queues").placeholder]);
    if (on.length) rows.push(["Enabled",on.join(", ")]);
    if (off.length) rows.push(["Disabled",off.join(", ")]);
    return rows;
  }
  window.VexaHardware = {init, read, setImage, summary};
})();
