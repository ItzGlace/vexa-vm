(() => {
  "use strict";
  const root = document.querySelector("#vm-startup");
  if (!root) return;
  const { api, confirmAction, toast } = window.VexaPanel;
  const endpoint = "/api/v1/vms/" + location.pathname.split("/")[2] + "/startup";

  async function load() {
    root.textContent = "Reading startup policy…";
    try {
      render(await api(endpoint));
    } catch (error) {
      root.innerHTML = '<div class="panel flex items-center justify-between gap-3 p-4"><p role="alert"></p><button type="button" class="btn-secondary">Retry</button></div>';
      root.querySelector("p").textContent = error.message;
      root.querySelector("button").addEventListener("click", load);
    }
  }

  function render(policy) {
    root.innerHTML = '<form class="panel space-y-3 p-4">' +
      '<div class="flex flex-wrap items-center justify-between gap-2"><h2>Ordered startup</h2><span class="badge"></span></div>' +
      '<p class="text-sm text-slate-400">Starts on the next host boot, in ascending order. Each delay begins after the previous power job finishes. A panel restart never repeats the sequence.</p>' +
      '<label class="flex items-center gap-2 text-sm"><input name="enabled" type="checkbox"> Start this VM through Vexa</label>' +
      '<div class="grid gap-3 sm:grid-cols-2">' +
      '<label><span class="label">Order (1–999)</span><input class="field" name="priority" type="number" min="1" max="999" required></label>' +
      '<label><span class="label">Delay before start (seconds)</span><input class="field" name="delay" type="number" min="0" max="600" required></label>' +
      '</div><div class="flex flex-wrap items-center justify-end gap-2"><p class="mr-auto text-xs text-slate-500" role="status"></p>' +
      '<button type="button" class="btn-secondary">Refresh</button><button class="btn-primary" type="submit">Save startup policy</button></div></form>';
    const form = root.querySelector("form");
    const { enabled, priority, delay } = form.elements;
    const save = form.querySelector("[type=submit]");
    const refresh = form.querySelector("button[type=button]");
    const status = form.querySelector("[role=status]");
    root.querySelector(".badge").textContent = policy.enabled ? "Enabled" : "Disabled";
    enabled.checked = policy.enabled;
    priority.value = policy.order;
    delay.value = policy.delay_seconds;
    enabled.disabled = !policy.can_edit || Boolean(policy.unavailable && !policy.enabled);
    save.hidden = enabled.disabled;
    status.textContent = policy.unavailable || (policy.can_edit
      ? "Node and VM maintenance prevent scheduled starts."
      : "Read only");
    const sync = () => {
      priority.disabled = delay.disabled = !enabled.checked || enabled.disabled || Boolean(policy.unavailable);
      save.disabled = enabled.disabled || Boolean(policy.unavailable && enabled.checked);
    };
    sync();
    enabled.addEventListener("change", sync);
    refresh.addEventListener("click", load);
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (save.disabled || enabled.disabled) return;
      const body = {
        vm_id: policy.vm_id, revision: policy.revision, enabled: enabled.checked,
        order: enabled.checked ? Number(priority.value) : policy.order,
        delay_seconds: enabled.checked ? Number(delay.value) : policy.delay_seconds,
      };
      save.disabled = refresh.disabled = true;
      try {
        const message = body.enabled
          ? "On the next host boot Vexa will request a start at order " + body.order + " after waiting " + body.delay_seconds + " seconds. Existing libvirt autostart settings remain unchanged."
          : "Vexa will skip this VM in future boot sequences. Its current power state stays unchanged.";
        if (!await confirmAction({ title: "Change ordered startup?", message, confirmLabel: "Save policy", danger: false })) return;
        render(await api(endpoint, { method: "PUT", body }));
        toast("Startup policy saved", "success");
      } catch (error) {
        status.textContent = error.message;
        toast(error.message, "error", error.requestId);
      } finally {
        refresh.disabled = false;
        sync();
      }
    });
  }
  load();
})();
