(() => {
  "use strict";

  const root = document.querySelector("[data-market-page], [data-market-detail], [data-market-create]");
  if (!root) return;
  const { api, escapeHtml: esc, dateTime } = window.VexaPanel;
  const page = root.hasAttribute("data-market-page");
  const creating = root.hasAttribute("data-market-create");
  const $ = (selector, el = root) => el.querySelector(selector);
  const byId = id => document.getElementById(id);
  const request = (path, opts) => api(`/api/v1${path}`, { timeoutMs: 15000, ...opts });
  const icon = path => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="${path}"/></svg>`;
  const close = `<button type="button" class="btn-secondary" data-close aria-label="Close dialog">${icon("M6 6l12 12M18 6L6 18")}</button>`;
  const active = item => ["queued", "running"].includes(item.status);
  const nameOf = item => catalog.items.find(app => app.id === item.application_id)?.name || item.application_id;
  const stateBadge = (text, tone = "") => `<span class="market-state" data-tone="${tone}">${esc(text)}</span>`;
  const resources = (vcpus, ram, disk) => `${vcpus || "—"} vCPU · ${ram || "—"} MiB RAM · ${disk || "—"} GiB disk`;
  const errorText = error => error.message + (error.requestId ? ` · Request ${error.requestId}` : "");
  const errorNotice = error => `<div class="market-notice" role="alert">${esc(errorText(error))} <button type="button" class="market-text-action" data-reload>Try again</button></div>`;
  // Resolve only bundled assets. Never form a URL from an unknown manifest id.
  const logos = new Set([
    "apache", "cloudpanel", "coolify", "cpanel", "cyberpanel", "directadmin", "docker",
    "gitea", "gitlab", "grafana", "haproxy", "hestiacp", "mariadb", "mysql", "nextcloud",
    "nginx", "php", "portainer", "postgresql", "prometheus", "pterodactyl", "redis",
    "uptimekuma", "webmin", "wordpress",
  ]);
  const rasterLogos = new Set(["3xui", "aapanel", "cgpanel", "dockercompose", "imonitor"]);
  const logoVersion = new URL(document.currentScript?.src || location.href).searchParams.get("v");
  const revision = logoVersion ? "?v=" + encodeURIComponent(logoVersion) : "";
  const dockerRecipes = new Set(["docker", "docker-compose", "portainer", "uptime-kuma", "gitea", "wordpress", "nextcloud", "gitlab", "grafana", "prometheus"]);
  const symbols = new Map([
    ["Control panels", "M3 4h18v16H3zM3 9h18M9 9v11"],
    ["Databases", "M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0m0 0v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0"],
    ["Web servers", "M3 3h18v7H3zM3 14h18v7H3zM6 6.5h2M6 17.5h2"],
    ["Monitoring", "M2 12h5l3-8 4 16 3-8h5"],
    ["Development", "M8 6l-6 6 6 6m8-12 6 6-6 6M14 3l-4 18"],
    ["Networking", "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4m-6 4v-4h12v4"],
  ]);
  function appIcon(app) {
    const key = app.id.replaceAll("-", "");
    let glyph;
    if (rasterLogos.has(key)) {
      glyph = `<img src="/static/images/apps/${key}.png${revision}" alt="" width="24" height="24">`;
    } else if (logos.has(key)) {
      glyph = `<svg viewBox="0 0 24 24"><use href="/static/images/applications.svg${revision}#${key}"/></svg>`;
    } else {
      glyph = icon(symbols.get(app.category) || "M12 2 3 7v10l9 5 9-5V7L12 2ZM3 7l9 5 9-5m-9 5v10");
    }
    return `<span class="market-icon" aria-hidden="true">${glyph}</span>`;
  }

  let catalog, vm, history, image, choice, polling, selectedId = "", generation = 0;
  let listRoot, pageIndex = 0;
  const perPage = 12;
  const endpoint = id => `/vms/${encodeURIComponent(id)}/applications`;
  const modal = document.createElement("dialog");
  modal.className = "market-dialog";
  modal.setAttribute("aria-labelledby", "application-title");
  document.body.append(modal);
  root.classList.add("market");

  function selectedGuest() {
    if (!creating) return vm;
    const value = id => Number(byId(id)?.value);
    return {
      name: byId("create-name")?.value.trim() || "New guest",
      os_family: image?.os_family || "", vcpus: value("create-cpu"),
      memory_mib: value("create-ram"), disk_gib: value("create-disk"),
      guest_agent: byId("hardware-guest_agent")?.checked ?? image?.guestAgent,
    };
  }

  function requirements(app, retry) {
    const guest = selectedGuest();
    const checks = [];
    function check(ok, label) { checks.push({ ok: Boolean(ok), label }); }
    check(app.installable, app.status || (app.installable ? "Installer available" : "Manual installation required"));
    if (!app.installable) return checks;
    if (!catalog.can_install) check(false, catalog.reason || "Administrator session and libvirt required.");
    if (!guest) {
      check(false, "Select a target virtual machine to check requirements.");
      return checks;
    }
    if (creating) {
      check(image && image.mode !== "manual" && image.cloudInit, "Automated Linux cloud image");
      check(document.querySelector("[name=start_after_create]")?.checked, "Start after creation");
      check(guest.guest_agent, "QEMU Guest Agent enabled");
    } else {
      check(history?.can_install, history?.reason || (history?.can_install ? "Guest supports installation" : "Checking guest availability…"));
      const current = history?.items.filter(job => !job.retired) || [];
      const failed = current.find(job => job.application_id === app.id && job.status === "failed");
      if (failed && retry?.id !== failed.id) check(false, failed.retry_safe
        ? "Retry the failed installation from the history above."
        : "This failed installation requires manual review.");
      if (current.some(job => job.application_id === app.id && job.status === "succeeded")) check(false, "Installation already recorded for this guest.");
      if (app.control_panel && current.some(job => job.application_id !== app.id && catalog.items.some(other => other.control_panel && other.id === job.application_id))) {
        check(false, "This guest has a different control panel in its installation history.");
      }
    }
    const os = String(history?.os_id || guest.os_family).toLowerCase();
    const osMatch = app.oses.some(id => id.toLowerCase() === os);
    if (creating && os === "linux") check(true, `Guest must report ${app.oses.join(" or ")} after boot.`);
    else if (creating || osMatch || history?.os_id) check(osMatch, `Supported system · ${app.oses.join(", ")}`);
    check(guest.vcpus >= app.min_vcpus && guest.memory_mib >= app.min_memory_mib && guest.disk_gib >= app.min_disk_gib,
      `Allocated · ${resources(guest.vcpus, guest.memory_mib, guest.disk_gib)}`);
    return checks;
  }

  function blocked(app) { return requirements(app).find(row => !row.ok); }
  function creationPayload() {
    if (!creating || !choice) return {};
    const failure = blocked(choice.app);
    if (failure) throw Error(`${choice.app.name} requires a configuration change. ${failure.label}`);
    return { application: { ...choice.body } };
  }
  window.VexaApplications = Object.freeze({
    creationPayload,
    creationSummary: () => choice
      ? [choice.app.name, ...Object.values(choice.body.options), `${choice.body.timeout_seconds} s timeout`].join(" · ")
      : "No application",
  });

  function showChoice() {
    const failure = choice && blocked(choice.app);
    root.innerHTML = `<div class="panel market-launch"><div>
      <h3>${choice ? esc(choice.app.name) : "Applications"}</h3>
      <p class="market-muted">${choice ? esc(window.VexaApplications.creationSummary()) : "Optionally install software inside the guest after first boot."}</p>
      ${failure ? `<p data-tone="error" role="alert">${esc(failure.label)}</p>` : ""}
      </div><div class="market-actions">${choice ? '<button type="button" class="btn-secondary" data-remove>Remove</button>' : ""}
      <button type="button" class="btn-secondary" data-choose>${choice ? "Change application" : "Choose application"}</button></div></div>`;
    $("[data-choose]").onclick = showPicker;
    if (choice) $("[data-remove]").onclick = () => { choice = null; showChoice(); };
  }

  function showPicker() {
    modal.classList.add("market-wide");
    modal.innerHTML = `<header class="market-dialog-head"><div><h2 id="application-title">Choose an application</h2>
      <p class="market-muted">${esc(selectedGuest().name)} · ${esc(image?.name || "Select an image first")}</p></div>${close}</header>
      <div class="market-dialog-body"><div class="market"></div></div>`;
    $("[data-close]", modal).onclick = () => modal.close();
    listRoot = $(".market", modal);
    if (!catalog.can_install) listRoot.innerHTML = `<p class="market-notice">${esc(catalog.reason || "Installation unavailable.")}</p>`;
    mountList();
    if (!modal.open) modal.showModal();
    $("[type=search]", listRoot).focus();
  }

  function mountList() {
    pageIndex = 0;
    const categories = [...new Set(catalog.items.map(app => app.category))].sort();
    listRoot.insertAdjacentHTML("beforeend", `<section class="market-catalog" aria-label="Catalog">
      <div class="market-line"><h2>Catalog <span class="market-caption">Preview · Verify installers on a disposable guest before production use.</span></h2><p data-count role="status" class="market-muted"></p></div>
      <div class="market-tools">
        <label class="market-search">${icon("M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6")}
          <input class="field" type="search" aria-label="Search applications" placeholder="Search applications" autocomplete="off"></label>
        <label><select class="field" aria-label="Category" data-category><option value="">All categories</option>
          ${categories.map(cat => `<option>${esc(cat)}</option>`).join("")}</select></label>
        <label><select class="field" aria-label="Availability" data-filter><option value="">All applications</option>
          <option value="auto">Automated</option><option value="manual">Manual only</option>
          <option value="ready">Eligible for review</option></select></label>
        <label><select class="field" aria-label="Sort applications" data-sort><option value="">Automated first</option>
          <option value="name">Name A–Z</option><option value="ram">Least RAM</option></select></label>
      </div>
      <div class="panel market-rows"></div>
      <div class="market-line" data-pager><button type="button" class="btn-secondary" data-prev>Previous</button>
        <span class="market-muted" data-position></span><button type="button" class="btn-secondary" data-next>Next</button></div>
    </section>`);
    const el = $(".market-catalog", listRoot);
    $(".market-tools", el).oninput = () => { pageIndex = 0; drawRows(); };
    function go(step) {
      pageIndex += step;
      drawRows();
      $(".market-row", el)?.focus();
    }
    $("[data-prev]", el).onclick = () => go(-1);
    $("[data-next]", el).onclick = () => go(1);
    $(".market-rows", el).onclick = event => {
      const row = event.target.closest("[data-app-id]");
      if (row) review(catalog.items.find(app => app.id === row.dataset.appId));
    };
    drawRows();
  }

  function drawRows() {
    const el = $(".market-catalog", listRoot);
    if (!el) return;
    const query = $("[type=search]", el).value.trim().toLowerCase();
    const category = $("[data-category]", el).value;
    const filter = $("[data-filter]", el).value;
    const sort = $("[data-sort]", el).value;
    const rows = catalog.items.filter(app =>
      (!query || [app.name, app.description, app.category, ...app.oses].join(" ").toLowerCase().includes(query))
      && (!category || app.category === category)
      && (filter !== "auto" || app.installable) && (filter !== "manual" || !app.installable)
      && (filter !== "ready" || !blocked(app)));
    rows.sort((a, b) => {
      const order = sort === "ram" ? (a.min_memory_mib || Infinity) - (b.min_memory_mib || Infinity)
        : sort ? 0 : Number(b.installable) - Number(a.installable);
      return order || a.name.localeCompare(b.name);
    });
    const pages = Math.ceil(rows.length / perPage);
    pageIndex = Math.max(0, Math.min(pageIndex, pages - 1));
    $("[data-count]", el).textContent = `${rows.length} of ${catalog.items.length} applications`;
    $("[data-pager]", el).hidden = pages < 2;
    $("[data-position]", el).textContent = `Page ${pageIndex + 1} of ${pages}`;
    $("[data-prev]", el).disabled = pageIndex <= 0;
    $("[data-next]", el).disabled = pageIndex >= pages - 1;
    const offset = pageIndex * perPage;
    $(".market-rows", el).innerHTML = rows.slice(offset, offset + perPage).map(app => {
      const status = !app.installable ? stateBadge("Manual only")
        : !selectedGuest() ? stateBadge("Automated", "busy")
        : blocked(app) ? stateBadge("Unavailable") : stateBadge("Review", "ok");
      return `<button type="button" class="market-row" data-app-id="${esc(app.id)}" aria-haspopup="dialog">
        ${appIcon(app)}<span><span class="market-row-title">${esc(app.name)}</span>
        <span class="market-row-brief">${esc(app.description)}</span></span>
        <span class="market-category">${esc(app.category)}</span>
        <span class="market-version" title="${esc(app.version)}">${esc(app.version)}</span>
        ${status}<span class="market-arrow">${icon("m9 6 6 6-6 6")}</span></button>`;
    }).join("") || '<p class="market-empty">No matching applications. Check the guest and filters.</p>';
  }

  function review(app, retry) {
    const guest = selectedGuest();
    const target = selectedId;
    const checks = requirements(app, retry);
    const allowed = checks.every(check => check.ok);
    const fields = retry ? [] : app.fields;
    const fact = (label, value) => `<dt>${label}</dt><dd>${esc(value || "See documentation")}</dd>`;
    const doc = /^https:\/\//i.test(app.source) ? `<a class="market-text-action" target="_blank" rel="noopener noreferrer" href="${esc(app.source)}">Official documentation ↗</a>` : "";
    modal.classList.remove("market-wide");
    modal.innerHTML = `<header class="market-dialog-head">${appIcon(app)}<div><h2 id="application-title">${esc(app.name)}</h2>
      <p class="market-muted">${esc(app.category)} · ${esc(app.version)}</p></div>${close}</header>
      <div class="market-dialog-body"><div class="market-stack">
        <p>${esc(app.description)} ${doc}</p>
        <dl class="market-facts">
          ${fact("License", app.license)}
          ${fact("Guest OS", app.installable ? app.oses.map(os => ({ ubuntu: "Ubuntu 22.04/24.04", debian: "Debian 12/13" }[os] || os)).join(" · ") + " · amd64" : app.oses.join(", "))}
          ${fact("Minimum", resources(app.min_vcpus, app.min_memory_mib, app.min_disk_gib))}
          ${fact("Ports", app.ports.join(", "))}
        </dl>
        <div class="market-checks">
          <h3>${guest ? `Target · ${esc(guest.name)}` : "Requirements"}</h3>
          <ul>${checks.map(row => `<li><span data-tone="${row.ok ? "ok" : "error"}" aria-label="${row.ok ? "Met" : "Unavailable"}">
            ${icon(row.ok ? "m4 12 5 5L20 6" : "M6 6l12 12M6 18 18 6")}</span>${esc(row.label)}</li>`).join("")}</ul>
        </div>
        ${allowed ? `<div class="market-fields">
          ${fields.map(field => `<label><span class="label">${esc(field.label)}</span>
            <select class="field" data-option="${esc(field.name)}">${field.options.map(value =>
              `<option value="${esc(value)}"${field.default === value ? " selected" : ""}>${esc(value)}</option>`).join("")}</select>
            <span class="market-caption">${esc(field.help)}</span></label>`).join("")}
          <label><span class="label">Timeout (seconds)</span><input type="number" required class="field" min="120" max="3600" step="1" value="${app.id === "gitlab" ? 3600 : 900}" data-timeout>
            <span class="market-caption">120–3600 seconds</span></label>
        </div>
        <p class="market-notice">${retry ? "Retry uses the options from the failed attempt. " : ""}The installer runs as root inside this guest. ${dockerRecipes.has(app.id) ? "It uses a local Docker Engine 28 or newer, or installs Docker CE on a clean guest. " : ""}Review the guest firewall before exposing any ports. The installer checks the operating system before making changes.</p>
        <label class="market-confirm"><input type="checkbox" data-consent>
          <span>I authorize ${esc(app.name)} installation on <strong>${esc(guest.name)}</strong>${creating ? " after first boot" : ""}.</span></label>` : ""}
        <p role="alert" class="market-notice"></p>
      </div></div>
      <footer class="market-actions market-dialog-foot">
        <button type="button" class="btn-secondary" data-back>${creating ? "Back to catalog" : "Close"}</button>
        ${allowed ? `<button type="button" class="btn-primary" data-install disabled>${creating ? "Add to VM" : retry ? "Retry installation" : "Install application"}</button>` : ""}
      </footer>`;
    $("[data-close]", modal).onclick = () => modal.close();
    $("[data-back]", modal).onclick = creating ? showPicker : () => modal.close();
    if (!modal.open) modal.showModal();
    $("[data-close]", modal).focus();
    if (!allowed) return;
    const consent = $("[data-consent]", modal);
    const submit = $("[data-install]", modal);
    const timeout = $("[data-timeout]", modal);
    consent.onchange = () => { submit.disabled = !consent.checked; };
    submit.onclick = async () => {
      if (!consent.checked || !timeout.reportValidity() || target !== selectedId) return;
      const failure = requirements(app, retry).find(row => !row.ok);
      const alert = $("[role=alert]", modal);
      if (failure) { alert.textContent = failure.label; return; }
      const options = Object.fromEntries(Array.from(modal.querySelectorAll("[data-option]"), input => [input.dataset.option, input.value]));
      const body = { application_id: app.id, confirm: true, timeout_seconds: timeout.valueAsNumber,
        ...(retry ? { retry_of: retry.id } : { options }) };
      if (creating) {
        choice = { app, body };
        modal.close();
        showChoice();
        $("[data-choose]").focus();
        return;
      }
      const controls = modal.querySelectorAll("button, input, select");
      controls.forEach(control => { control.disabled = true; });
      modal.oncancel = event => event.preventDefault();
      submit.textContent = "Submitting…";
      try {
        const result = await request(endpoint(target), { method: "POST", body });
        modal.close();
        history.items.unshift(result.installation);
        history.can_install = false;
        drawJobs();
        await loadGuest(target);
      } catch (error) {
        alert.textContent = errorText(error) + " Check installation history before retrying.";
        alert.scrollIntoView({ block: "nearest" });
        controls.forEach(control => { control.disabled = false; });
        consent.checked = false;
        submit.disabled = true;
        submit.textContent = retry ? "Retry installation" : "Install application";
      } finally {
        modal.oncancel = null;
      }
    };
  }

  function drawJobs() {
    const jobs = $("[data-jobs]");
    const open = new Set(Array.from(jobs.querySelectorAll("details[open]"), el => el.dataset.job));
    const items = history.items;
    jobs.innerHTML = `<div class="market-line"><h3>Installation history</h3>
      <span class="market-muted">${esc(vm.name)} ${history.os_id ? ` · ${esc(history.os_id)}` : ""}</span></div>
      ${history.reason ? `<p class="market-notice">${esc(history.reason)}</p>` : ""}
      ${items.map((job, index) => {
        const percent = Math.max(0, Math.min(100, Number(job.progress_percent) || 0));
        const pending = active(job);
        const tone = pending ? "busy" : job.status === "succeeded" ? "ok" : "error";
        const retry = !job.retired && job.status === "failed" && job.retry_safe && history.can_install && items.find(item => item.application_id === job.application_id) === job;
        return `<div class="market-log"><details data-job="${esc(job.id)}" ${open.has(job.id) ? "open" : ""}>
          <summary>${esc(nameOf(job))}${stateBadge(job.status + (job.retired ? " · Previous OS" : pending ? ` · ${percent}%` : ""), tone)}
            <time>${esc(dateTime(job.updated_at))}</time></summary>
          <pre tabindex="0" aria-label="Installation log">${esc(job.logs.join("\n") || "Waiting for the first log entry…")}</pre>
          ${!job.retired && job.access ? `<p>${esc(job.access)}</p>` : ""}
          ${retry ? `<button type="button" class="btn-secondary" data-retry="${index}">Retry…</button>` : ""}
          </details>${pending ? `<progress aria-label="Installation progress" value="${percent}" max="100"></progress>` : ""}</div>`;
      }).join("") || '<p class="market-muted">No installations recorded for this guest.</p>'}`;
    jobs.onclick = event => {
      const button = event.target.closest("[data-retry]");
      if (!button) return;
      const job = items[Number(button.dataset.retry)];
      const app = catalog.items.find(item => item.id === job.application_id);
      if (app) review(app, job);
    };
  }

  async function loadGuest(id, poll = false) {
    const current = ++generation;
    window.clearTimeout(polling);
    selectedId = id;
    const jobs = $("[data-jobs]");
    const fact = $("[data-guest-description]");
    const refresh = $("[data-refresh-apps]");
    if (!poll) {
      history = null;
      vm = null;
      jobs.innerHTML = "";
      if (fact) fact.textContent = id ? "Checking guest…" : "Browse the catalog or select a guest.";
      refresh.disabled = true;
      drawRows();
    }
    if (!id) return;
    try {
      const [detail, records] = await Promise.all([
        poll ? { vm } : request(`/vms/${encodeURIComponent(id)}`),
        request(endpoint(id)),
      ]);
      if (generation !== current) return;
      vm = detail.vm;
      history = records;
      if (fact) fact.textContent = resources(vm.vcpus, vm.memory_mib, vm.disk_gib);
      drawJobs();
      drawRows();
      if (history.items.some(active)) {
        const tick = () => {
          if (generation !== current) return;
          if (document.hidden || !root.getClientRects().length) polling = window.setTimeout(tick, 3000);
          else loadGuest(id, true);
        };
        polling = window.setTimeout(tick, 3000);
      }
    } catch (error) {
      if (generation !== current) return;
      if (fact) fact.textContent = "Guest information unavailable";
      history = null;
      jobs.innerHTML = errorNotice(error);
      drawRows();
    } finally {
      if (generation === current) refresh.disabled = false;
    }
  }

  async function start() {
    ++generation;
    window.clearTimeout(polling);
    root.innerHTML = '<p role="status">Loading application catalog…</p>';
    try {
      const [manifest, inventory] = await Promise.all([
        request("/applications"),
        page ? request("/vms") : null,
      ]);
      catalog = manifest;
      if (creating) { showChoice(); return; }
      const refresh = '<button type="button" class="btn-secondary" data-refresh-apps>Refresh</button>';
      const vms = inventory?.items || [];
      root.innerHTML = `${page ? `<div class="panel market-box">
        <div class="market-picker"><label><span class="label">Target virtual machine</span>
        <select class="field" data-guest><option value="">${vms.length ? "Select a guest…" : "No virtual machines"}</option>
          ${vms.map(item => `<option value="${esc(item.id)}">${esc(item.name)} · ${esc(item.state)}</option>`).join("")}
        </select></label><p class="market-muted" data-guest-description></p>${refresh}</div>
        ${catalog.can_install ? "" : `<p class="market-notice">${esc(catalog.reason || "Installation unavailable.")}</p>`}
      </div>` : `<div class="market-line"><p class="market-muted">Check the guest before installing software.</p>${refresh}</div>`}
      <section class="panel market-box" aria-label="Installation history" data-jobs></section>`;
      listRoot = root;
      mountList();
      const select = $("[data-guest]");
      if (page) {
        if (vms.some(vm => vm.id === selectedId)) select.value = selectedId;
        select.onchange = () => loadGuest(select.value);
      }
      $("[data-refresh-apps]").onclick = () => loadGuest(selectedId);
      await loadGuest(page ? select.value : decodeURIComponent(location.pathname.split("/")[2]));
    } catch (error) {
      root.innerHTML = errorNotice(error);
    }
  }

  root.addEventListener("click", event => {
    if (event.target.closest("[data-reload]")) start();
  });
  if (creating) {
    document.addEventListener("vexa:image", event => {
      image = event.detail;
      if (choice) showChoice();
    });
    document.addEventListener("change", event => {
      if (choice && event.target.matches("#create-cpu, #create-ram, #create-disk, #hardware-guest_agent, [name=start_after_create]")) showChoice();
    });
  }
  if (root.hasAttribute("data-market-detail") && "IntersectionObserver" in window) {
    root.textContent = "Loading application catalog…";
    const observer = new IntersectionObserver(entries => {
      if (!entries.some(entry => entry.isIntersecting)) return;
      observer.disconnect();
      start();
    });
    observer.observe(root);
  } else {
    start();
  }
})();
