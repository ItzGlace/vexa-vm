(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const page = document.body?.dataset.page || "";
  const GiB = 1024 ** 3;
  const MiB = 1024 ** 2;

  const state = {
    ips: [],
    pools: [],
    images: [],
    currentVm: null,
    defaultQuotaBytes: undefined,
    publicVm: null,
    auth: null,
    secretTimer: null,
    createCapacity: null,
    freshStatusLink: null,
    updates: null,
  };

  class ApiError extends Error {
    constructor(message, status = 0, code = "request_failed", requestId = "", details = null) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.code = code;
      this.requestId = requestId;
      this.details = details;
    }
  }

  function cookie(name) {
    const match = document.cookie.split("; ").find((item) => item.startsWith(`${name}=`));
    return match ? decodeURIComponent(match.slice(name.length + 1)) : "";
  }

  function csrfToken() {
    const embedded = $("meta[name='csrf-token']")?.content || "";
    const publicRealm = page === "status" || page === "vnc" || location.pathname.startsWith("/status") || location.pathname.startsWith("/vnc");
    return embedded || (publicRealm ? cookie("vexa_status_csrf") : cookie("vexa_csrf")) || cookie("csrf_token") || "";
  }

  async function api(path, options = {}) {
    const { timeoutMs, ...requestOptions } = options;
    if (!timeoutMs) return apiRequest(path, requestOptions);
    const controller = new AbortController();
    const cancel = () => controller.abort();
    requestOptions.signal?.addEventListener("abort", cancel, { once: true });
    if (requestOptions.signal?.aborted) cancel();
    let timer;
    try {
      return await Promise.race([
        apiRequest(path, { ...requestOptions, signal: controller.signal }),
        new Promise((_, reject) => { timer = setTimeout(() => {
          reject(new ApiError("The request timed out. Check the connection and retry.", 408, "request_timeout"));
          controller.abort();
        }, timeoutMs); }),
      ]);
    } finally {
      clearTimeout(timer);
      requestOptions.signal?.removeEventListener("abort", cancel);
    }
  }

  async function apiRequest(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    headers.set("Accept", "application/json");
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const token = csrfToken();
      if (token) headers.set("X-CSRF-Token", token);
    }
    let body = options.body;
    if (body !== undefined && body !== null && !(body instanceof FormData) && typeof body !== "string") {
      headers.set("Content-Type", "application/json");
      body = JSON.stringify(body);
    }
    const response = await fetch(path, {
      ...options,
      method,
      headers,
      body,
      credentials: "same-origin",
      cache: options.cache || "no-store",
    });
    const requestId = response.headers.get("x-request-id") || "";
    const contentType = response.headers.get("content-type") || "";
    let payload = null;
    if (response.status !== 204) {
      payload = contentType.includes("json") ? await response.json().catch(() => null) : await response.text().catch(() => "");
    }
    if (!response.ok) {
      const error = payload?.error || payload || {};
      const message = typeof error === "string" ? error : error.message || `Request failed with status ${response.status}`;
      throw new ApiError(message, response.status, error.code || "request_failed", error.request_id || requestId, error.details || null);
    }
    return payload;
  }

  async function apiFirst(paths, options = {}) {
    let lastError;
    for (const path of paths) {
      try {
        return await api(path, options);
      } catch (error) {
        lastError = error;
        if (!(error instanceof ApiError) || ![404, 405].includes(error.status)) throw error;
      }
    }
    throw lastError || new ApiError("No compatible endpoint is available.");
  }

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>'"]/g, (character) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;",
    })[character]);
  }

  function asArray(value) {
    if (Array.isArray(value)) return value;
    if (value === null || value === undefined || value === "") return [];
    return [value];
  }

  function listPayload(payload) {
    if (Array.isArray(payload)) return { items: payload, page: {} };
    return { items: payload?.items || payload?.data || payload?.results || [], page: payload?.page || {} };
  }

  function finite(value, fallback = 0) {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  // GiB is a power of two. A safe byte count round-trips without discarding
  // sub-GiB quotas. Blank means "inherit" on create and "leave alone" on edit.
  function quotaGiB(bytes) {
    return (bytes ?? 0) / GiB;
  }

  function quotaUpdate(value, previousBytes) {
    if (value == null || !String(value).trim()) return {};
    const amount = Number(value);
    if (amount === 0 && /[1-9]/.test(String(value).split(/[eE]/)[0])) {
      throw new ApiError("Enter at least one byte or exactly 0 for unlimited traffic.");
    }
    if (previousBytes !== undefined && amount === quotaGiB(previousBytes)) return {};
    const rawBytes = amount * GiB;
    const bytes = Math.round(rawBytes);
    if (!Number.isSafeInteger(bytes) || rawBytes < 0 || (amount > 0 && rawBytes < 1)) {
      throw new ApiError("Enter 0 for unlimited traffic or an allowance between 1 byte and 8 PiB (exclusive).");
    }
    return { traffic_limit_bytes: bytes };
  }

  function defaultQuotaUpdate(value, previousBytes) {
    const { traffic_limit_bytes: quota } = quotaUpdate(value, previousBytes);
    return quota === undefined ? {} : { default_traffic_quota_bytes: quota };
  }

  function operationTerminalError(operation) {
    if (!operation || !["failed", "cancelled"].includes(operation.status)) return null;
    const detail = operation.error;
    const message = typeof detail === "string"
      ? detail.trim()
      : detail?.message || operation.message || (operation.status === "cancelled" ? "Operation was cancelled" : "Operation failed");
    const code = typeof detail === "object" && detail?.code
      ? detail.code
      : operation.status === "cancelled" ? "operation_cancelled" : "operation_failed";
    const requestId = typeof detail === "object" && detail?.request_id ? detail.request_id : "";
    return new ApiError(
      message || (operation.status === "cancelled" ? "Operation was cancelled" : "Operation failed"),
      operation.status === "cancelled" ? 409 : 400,
      code,
      requestId,
    );
  }

  function clamp(value, minimum = 0, maximum = 100) {
    return Math.min(maximum, Math.max(minimum, finite(value)));
  }

  function bytes(value, digits = 1) {
    const count = finite(value);
    if (count === 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    const index = Math.min(Math.floor(Math.log(Math.abs(count)) / Math.log(1024)), units.length - 1);
    const scaled = count / (1024 ** Math.max(0, index));
    return `${scaled.toFixed(index === 0 ? 0 : digits)} ${units[Math.max(0, index)]}`;
  }

  function bitsPerSecond(value) {
    const count = finite(value);
    const units = ["bit/s", "Kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
    if (count <= 0) return "0 bit/s";
    const index = Math.min(Math.floor(Math.log(count) / Math.log(1000)), units.length - 1);
    return `${(count / (1000 ** index)).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
  }

  function byteRate(value) {
    return `${bytes(value)}/s`;
  }

  function dateTime(value) {
    if (!value) return "Never";
    const date = typeof value === "number" && value < 1e12 ? new Date(value * 1000) : new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date);
  }

  function unixSeconds(value) {
    if (!value) return null;
    const timestamp = new Date(value).getTime();
    return Number.isFinite(timestamp) ? Math.floor(timestamp / 1000) : null;
  }

  function relativeTime(value) {
    if (!value) return "Unknown";
    const date = typeof value === "number" && value < 1e12 ? new Date(value * 1000) : new Date(value);
    const delta = date.getTime() - Date.now();
    const abs = Math.abs(delta);
    const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
    if (abs < 60_000) return formatter.format(Math.round(delta / 1000), "second");
    if (abs < 3_600_000) return formatter.format(Math.round(delta / 60_000), "minute");
    if (abs < 86_400_000) return formatter.format(Math.round(delta / 3_600_000), "hour");
    return formatter.format(Math.round(delta / 86_400_000), "day");
  }

  function percent(value, digits = 0) {
    return `${finite(value).toFixed(digits)}%`;
  }

  function splitLines(value) {
    return String(value || "").split(/[\n,]+/).map((item) => item.trim()).filter(Boolean);
  }

  let uuidFallbackCounter = 0;

  function randomUuid() {
    const cryptoApi = window.crypto || window.msCrypto;
    if (cryptoApi && typeof cryptoApi.randomUUID === "function") {
      try {
        return cryptoApi.randomUUID();
      } catch {
        // randomUUID can be unavailable in non-secure HTTP contexts even when
        // the rest of the Web Crypto API is present.
      }
    }

    const values = new Uint8Array(16);
    if (cryptoApi && typeof cryptoApi.getRandomValues === "function") {
      cryptoApi.getRandomValues(values);
    } else {
      // Idempotency keys are collision guards, not credentials. This final
      // fallback keeps older browsers usable when Web Crypto is absent.
      uuidFallbackCounter = (uuidFallbackCounter + 1) >>> 0;
      let seed = (Date.now() ^ uuidFallbackCounter) >>> 0;
      for (let index = 0; index < values.length; index += 1) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        values[index] = (Math.floor(Math.random() * 256) ^ (seed >>> 24)) & 255;
      }
    }

    values[6] = (values[6] & 15) | 64;
    values[8] = (values[8] & 63) | 128;
    const hex = Array.from(values, (value) => value.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function setText(selector, value, root = document) {
    const element = typeof selector === "string" ? $(selector, root) : selector;
    if (element) element.textContent = value ?? "";
  }

  function setProgress(selector, value) {
    const element = typeof selector === "string" ? $(selector) : selector;
    if (!element) return;
    const normalized = clamp(value);
    element.style.width = `${normalized}%`;
    element.closest(".metric-track")?.setAttribute("role", "progressbar");
    element.closest(".metric-track")?.setAttribute("aria-valuenow", String(Math.round(normalized)));
    element.closest(".metric-track")?.setAttribute("aria-valuemin", "0");
    element.closest(".metric-track")?.setAttribute("aria-valuemax", "100");
  }

  function statusInfo(rawState) {
    const value = String(rawState || "unknown").toLowerCase().replaceAll("_", "-");
    if (["running", "on", "active", "up"].includes(value)) return { key: "running", label: "Running", dot: "bg-emerald-300", classes: "border-emerald-300/20 bg-emerald-300/[.07] text-emerald-200" };
    if (["stopped", "off", "offline", "shutoff", "shutdown"].includes(value)) return { key: "stopped", label: "Stopped", dot: "bg-slate-400", classes: "border-white/10 bg-white/[.035] text-slate-300" };
    if (["paused", "suspended"].includes(value)) return { key: "paused", label: "Paused", dot: "bg-amber-300", classes: "border-amber-300/20 bg-amber-300/[.07] text-amber-200" };
    if (["building", "creating", "provisioning", "reinstalling", "pending"].includes(value)) return { key: "building", label: "Building", dot: "bg-orbit-300", classes: "border-orbit-300/20 bg-orbit-300/[.07] text-orbit-300" };
    if (["error", "failed", "crashed"].includes(value)) return { key: "error", label: value === "crashed" ? "Crashed" : "Error", dot: "bg-rose-300", classes: "border-rose-300/20 bg-rose-300/[.07] text-rose-200" };
    if (["locked", "blocked"].includes(value)) return { key: "locked", label: "Locked", dot: "bg-nebula-300", classes: "border-nebula-300/20 bg-nebula-300/[.07] text-nebula-200" };
    return { key: value, label: value === "unknown" ? "Unknown" : value.replace(/(^|-)(\w)/g, (_, space, letter) => `${space ? " " : ""}${letter.toUpperCase()}`), dot: "bg-slate-500", classes: "border-white/10 bg-white/[.025] text-slate-400" };
  }

  function statusBadge(rawState) {
    const status = statusInfo(rawState);
    return `<span class="badge ${status.classes}"><span class="h-1.5 w-1.5 rounded-full ${status.dot}" aria-hidden="true"></span>${escapeHtml(status.label)}</span>`;
  }

  function normalizeVm(vm = {}) {
    const metrics = vm.metrics || vm.usage || vm.stats || {};
    const network = vm.network || {};
    const traffic = vm.traffic_quota || vm.traffic || {};
    const image = vm.image || {};
    const structuredIps = asArray(vm.ip_addresses || vm.addresses);
    const byIp = (scope, family) => structuredIps.filter((item) => typeof item === "object" && (!scope || item.scope === scope) && (item.family === family || item.family === (family === "ipv4" ? "v4" : "v6"))).map((item) => item.address);
    const structuredPublicV4 = byIp("public", "ipv4"); const structuredPublicV6 = byIp("public", "ipv6");
    const structuredPrivateV4 = byIp("private", "ipv4"); const structuredPrivateV6 = byIp("private", "ipv6");
    const publicV4 = vm.public_ipv4 || network.public_ipv4 || (structuredPublicV4.length ? structuredPublicV4 : (vm.public_ip && !String(vm.public_ip).includes(":") ? [vm.public_ip] : []));
    const publicV6 = vm.public_ipv6 || network.public_ipv6 || (structuredPublicV6.length ? structuredPublicV6 : (vm.public_ip && String(vm.public_ip).includes(":") ? [vm.public_ip] : []));
    const ramTotal = finite(vm.ram_bytes, finite(vm.ram_mb ?? vm.ramMB) * MiB);
    const ramUsed = finite(metrics.ram_used_bytes, finite(metrics.ram_mb) * MiB);
    const diskTotal = finite(vm.disk_bytes, finite(vm.disk_gb ?? vm.diskGB) * GiB);
    const trafficLimit = vm.traffic_limit_bytes ?? traffic.limit_bytes ?? (finite(vm.traffic_quota_mb) > 0 ? finite(vm.traffic_quota_mb) * MiB : null);
    const trafficUsed = finite(vm.traffic_used_bytes ?? traffic.used_bytes ?? metrics.traffic_used_bytes ?? metrics.used_bytes);
    return {
      ...vm,
      id: vm.id || vm.uuid || vm.name,
      name: vm.name || vm.hostname || "Unnamed VM",
      hostname: vm.hostname || vm.name || "—",
      state: vm.state || vm.power_state || "unknown",
      osName: image.name || image.display_name || vm.os_name || vm.os_family || vm.os || vm.iso || vm.image_slug || "Unknown OS",
      osVersion: image.version || vm.os_version || "",
      publicV4: asArray(publicV4),
      publicV6: asArray(publicV6),
      privateV4: asArray(vm.private_ipv4 || network.private_ipv4 || structuredPrivateV4),
      privateV6: asArray(vm.private_ipv6 || network.private_ipv6 || structuredPrivateV6),
      cpu: finite(vm.cpu ?? vm.vcpus, 1),
      cpuPct: finite(metrics.cpu_pct ?? metrics.cpu_percent ?? vm.cpu_pct),
      ramTotal,
      ramUsed: finite(metrics.memory_used_bytes, ramUsed),
      ramPct: finite(metrics.ram_pct, ramTotal > 0 ? finite(metrics.memory_used_bytes, ramUsed) * 100 / ramTotal : 0),
      diskTotal,
      diskPhysical: finite(vm.disk_physical_bytes ?? metrics.disk_used_bytes),
      diskReadBps: finite(metrics.disk_read_bps),
      diskWriteBps: finite(metrics.disk_write_bps),
      rxBps: finite(metrics.net_rx_bps ?? metrics.network_rx_bps ?? metrics.rx_bps ?? metrics.rx_rate_bps ?? metrics.instant_rx_Bps),
      txBps: finite(metrics.net_tx_bps ?? metrics.network_tx_bps ?? metrics.tx_bps ?? metrics.tx_rate_bps ?? metrics.instant_tx_Bps),
      trafficUsed,
      trafficLimit: trafficLimit === null || finite(trafficLimit) <= 0 ? null : finite(trafficLimit),
      trafficPct: trafficLimit && finite(trafficLimit) > 0 ? trafficUsed * 100 / finite(trafficLimit) : null,
      trafficBlocked: Boolean(traffic.network_blocked ?? vm.traffic_network_blocked),
      trafficExceeded: Boolean(traffic.exceeded ?? (trafficLimit && trafficUsed >= finite(trafficLimit))),
      trafficEnforcementError: traffic.enforcement_error || null,
      portMbps: finite(vm.port_limit_mbps ?? vm.network_limit_mbps ?? network.port_limit_mbps, 0),
      dns: asArray(vm.dns_servers || network.dns_servers || vm.dns).map((item) => typeof item === "object" ? item.address : item).filter(Boolean),
      owner: vm.owner || vm.related_user_service_id || "—",
      tags: asArray(vm.tags),
      guestAgent: Boolean(vm.guest_agent ?? vm.guest_agent_available),
      allowedActions: asArray(vm.allowed_actions || vm.available_actions),
    };
  }

  function formObject(form) {
    const result = {};
    const data = new FormData(form);
    for (const [key, value] of data.entries()) {
      if (key in result) result[key] = asArray(result[key]).concat(value);
      else result[key] = value;
    }
    for (const checkbox of $$("input[type='checkbox'][name]", form)) {
      if (!data.has(checkbox.name)) result[checkbox.name] = false;
      else if (checkbox.value === "on" && !Array.isArray(result[checkbox.name])) result[checkbox.name] = true;
    }
    return result;
  }

  function fillForm(form, values = {}) {
    if (!form) return;
    for (const field of $$('[name]', form)) {
      if (!(field.name in values)) continue;
      const value = values[field.name];
      if (field.type === "checkbox") field.checked = Array.isArray(value) ? value.includes(field.value) : Boolean(value);
      else if (field.type === "radio") field.checked = String(field.value) === String(value);
      else if (field.multiple) {
        const selected = asArray(value).map(String);
        for (const option of field.options) option.selected = selected.includes(option.value);
      } else if (Array.isArray(value) && field.tagName === "TEXTAREA") field.value = value.join("\n");
      else field.value = value ?? "";
    }
  }

  function toast(message, kind = "info", requestId = "") {
    const region = $("#toast-region");
    if (!region) return;
    const styles = kind === "error" ? "border-rose-300/25 bg-rose-950/95 text-rose-100" : kind === "success" ? "border-emerald-300/25 bg-emerald-950/95 text-emerald-100" : "border-orbit-300/20 bg-slate-950/95 text-slate-100";
    const item = document.createElement("div");
    item.className = `pointer-events-auto rounded-2xl border p-4 shadow-2xl backdrop-blur-xl ${styles}`;
    item.setAttribute("role", kind === "error" ? "alert" : "status");
    item.innerHTML = `<div class="flex items-start gap-3"><div class="min-w-0 flex-1"><p class="text-sm font-normal">${escapeHtml(message)}</p>${requestId ? `<p class="mt-1 font-mono text-[10px] opacity-60">${escapeHtml(requestId)}</p>` : ""}</div><button type="button" class="-mr-1 -mt-1 grid h-8 w-8 place-items-center rounded-lg opacity-60 hover:bg-white/10 hover:opacity-100" aria-label="Dismiss notification">×</button></div>`;
    $("button", item).addEventListener("click", () => item.remove());
    region.append(item);
    window.setTimeout(() => item.remove(), kind === "error" ? 9000 : 5000);
  }

  async function copyText(value, success = "Copied") {
    try {
      await navigator.clipboard.writeText(String(value));
      toast(success, "success");
    } catch {
      const textarea = document.createElement("textarea");
      textarea.value = String(value);
      textarea.style.position = "fixed";
      textarea.style.opacity = "0";
      document.body.append(textarea);
      textarea.select();
      document.execCommand("copy");
      textarea.remove();
      toast(success, "success");
    }
  }

  function randomPassword(length = 22) {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%_-";
    const values = new Uint32Array(length);
    const cryptoApi = window.crypto || window.msCrypto;
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== "function") {
      throw new ApiError("Secure password generation is not available in this browser. Enter a password manually.");
    }
    cryptoApi.getRandomValues(values);
    return Array.from(values, (value) => alphabet[value % alphabet.length]).join("");
  }

  function confirmAction({ title = "Confirm action", message = "", phrase = "", confirmLabel = "Confirm", danger = true } = {}) {
    const dialog = $("#confirm-dialog");
    if (!dialog) return Promise.resolve(window.confirm(message));
    if (dialog.open) return Promise.resolve(false);
    // Escape leaves returnValue unchanged. Never reuse a previous approval.
    dialog.returnValue = "cancel";
    setText("#confirm-title", title, dialog);
    setText("#confirm-message", message, dialog);
    setText("#confirm-phrase-label", phrase, dialog);
    const phraseWrap = $("#confirm-phrase-wrap", dialog);
    const phraseInput = $("#confirm-phrase", dialog);
    const submit = $("#confirm-submit", dialog);
    phraseWrap?.classList.toggle("hidden", !phrase);
    if (phraseInput) phraseInput.value = "";
    if (submit) {
      submit.textContent = confirmLabel;
      submit.className = danger ? "btn-danger" : "btn-primary";
      submit.disabled = Boolean(phrase);
    }
    const checkPhrase = () => { submit.disabled = phraseInput.value !== phrase; };
    if (phrase) phraseInput?.addEventListener("input", checkPhrase);
    dialog.showModal();
    return new Promise((resolve) => {
      dialog.addEventListener("close", () => {
        phraseInput?.removeEventListener("input", checkPhrase);
        resolve(dialog.returnValue === "confirm" && (!phrase || phraseInput?.value === phrase));
      }, { once: true });
    });
  }

  const chartObservers = new WeakMap();

  function renderChart(container, series, options = {}) {
    if (!container) return;
    chartObservers.get(container)?.disconnect();
    const lines = series.map((item, index) => ({
      label: item.label.replace(/ %$/, ""),
      color: ["var(--accent)", "var(--success)", "var(--muted)", "var(--danger)"][index % 4],
      values: asArray(item.values).map(value => value == null || !Number.isFinite(Number(value)) ? null : Number(value)),
    })).filter(item => item.values.some(value => value !== null));
    if (!lines.length) {
      container.innerHTML = '<p class="text-sm text-slate-500">No samples are available for this range.</p>';
      return;
    }
    const count = Math.max(...lines.map(item => item.values.length));
    const maximum = Math.max(1, finite(options.max), ...lines.flatMap(item => item.values));
    const format = options.formatY || Math.round;
    const times = asArray(options.timestamps).map(Number);
    const timed = times.length === count && times.every((time, index) => Number.isFinite(time) && time > 0 && (!index || time >= times[index - 1]));
    const span = timed ? times[count - 1] - times[0] : 0;
    const formatter = new Intl.DateTimeFormat(undefined, span >= 86400 ? { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" } :
      { hour: "2-digit", minute: "2-digit", ...(span < 300 ? { second: "2-digit" } : {}) });
    const timeAt = index => timed ? formatter.format(times[index] * 1000) : `#${index + 1}`;
    const position = index => count === 1 ? .5 : span ? (times[index] - times[0]) / span : index / (count - 1);
    container.innerHTML = `<div class="grid h-full w-full min-w-0 grid-rows-[auto_minmax(0,1fr)]">
      <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
        ${lines.map(line => `<span class="inline-flex items-center gap-1.5"><span class="h-0.5 w-4" style="background:${line.color}"></span>${escapeHtml(line.label)} <strong></strong></span>`).join("")}
        <span class="ml-auto" data-sample-time></span>
      </div>
      <div class="min-h-0 min-w-0" role="slider" tabindex="0" aria-label="${escapeHtml(options.label || "Performance history")}"
        aria-valuemin="1" aria-valuemax="${count}" title="Use the left and right arrow keys to inspect samples"></div>
    </div>`;
    const plot = $('[role="slider"]', container);
    const labels = $$("strong", container);
    let selected = count - 1;
    function draw() {
      const width = Math.max(160, plot.clientWidth);
      const height = Math.max(100, plot.clientHeight);
      const top = 17;
      const bottom = height - 26;
      const left = Math.min(width * .4, Math.max(36, String(format(maximum)).length * 6.7 + 8));
      const right = width - 6;
      const x = index => left + position(index) * (right - left);
      const y = value => bottom - clamp(value / maximum, 0, 1) * (bottom - top);
      const rules = [0, .25, .5, .75, 1].map(ratio => {
        const value = maximum * ratio;
        return `<line x1="${left}" x2="${right}" y1="${y(value)}" y2="${y(value)}" stroke="var(--line)"/>
          <text x="${left - 6}" y="${y(value) + 4}" text-anchor="end">${escapeHtml(format(value))}</text>`;
      }).join("");
      const paths = lines.map((line, i) => {
        const path = line.values.map((value, index) => {
          if (value === null) return "";
          return `${line.values[index - 1] == null ? "M" : "L"}${x(index).toFixed(2)},${y(value).toFixed(2)}`;
        }).join("");
        return `<path d="${path}" stroke="${line.color}" stroke-width="2" fill="none" stroke-linejoin="round" ${i ? 'stroke-dasharray="7 3"' : ""}/>`;
      }).join("");
      const ticks = Math.min(count, Math.max(2, Math.floor((right - left) / (span >= 86400 ? 124 : 80))));
      const axis = Array.from({ length: ticks }, (_, i) => {
        const index = ticks === 1 ? 0 : Math.round((count - 1) * i / (ticks - 1));
        return `<text x="${x(index)}" y="${height - 5}" text-anchor="${ticks === 1 ? "middle" : !i ? "start" : i === ticks - 1 ? "end" : "middle"}">${escapeHtml(timeAt(index))}</text>`;
      }).join("");
      plot.innerHTML = `<svg class="h-full w-full" aria-hidden="true" viewBox="0 0 ${width} ${height}" fill="var(--muted)" font-size="11">
        ${rules}${axis}${paths}<line data-cursor y1="${top}" y2="${bottom}" stroke="var(--muted)" stroke-dasharray="3 3"/>
        ${lines.map(line => `<circle r="3.5" fill="${line.color}" stroke="var(--surface)" stroke-width="1.5"/>`).join("")}
      </svg>`;
      const cursor = $("[data-cursor]", plot);
      const dots = $$("circle", plot);
      function inspect(index) {
        selected = Math.round(clamp(index, 0, count - 1));
        const time = timeAt(selected);
        setText("[data-sample-time]", time, container);
        for (const key of ["x1", "x2"]) cursor.setAttribute(key, x(selected));
        const values = lines.map((line, i) => {
          const value = line.values[selected];
          dots[i].style.display = value == null ? "none" : "";
          dots[i].setAttribute("cx", x(selected));
          dots[i].setAttribute("cy", y(value));
          labels[i].textContent = value == null ? "—" : format(value);
          return `${line.label} ${labels[i].textContent}`;
        });
        plot.setAttribute("aria-valuenow", selected + 1);
        plot.setAttribute("aria-valuetext", [time, ...values].join(", "));
      }
      inspect(selected);
      plot.onpointermove = event => {
        const target = event.clientX - plot.getBoundingClientRect().left;
        let lo = 0;
        let hi = count - 1;
        while (lo < hi) {
          const mid = Math.floor((lo + hi) / 2);
          if ((x(mid) + x(mid + 1)) / 2 < target) lo = mid + 1;
          else hi = mid;
        }
        inspect(lo);
      };
      plot.onpointerleave = () => { if (document.activeElement !== plot) inspect(count - 1); };
      plot.onkeydown = event => {
        const target = { ArrowLeft: selected - 1, ArrowDown: selected - 1, ArrowRight: selected + 1,
          ArrowUp: selected + 1, Home: 0, End: count - 1 }[event.key];
        if (typeof target === "number") { event.preventDefault(); inspect(target); }
      };
    }
    draw();
    if (typeof ResizeObserver !== "undefined") {
      const observer = new ResizeObserver(draw);
      observer.observe(plot);
      chartObservers.set(container, observer);
    }
  }


  async function followOperation(payload, onUpdate = () => {}) {
    const directOperation = payload?.id && (payload?.status || payload?.kind) ? payload : null;
    const operation = payload?.data?.operation || payload?.operation || directOperation;
    if (!operation?.id) return operation || payload;
    if (["succeeded", "failed", "cancelled"].includes(operation.status)) {
      onUpdate(operation);
      const terminalError = operationTerminalError(operation);
      if (terminalError) throw terminalError;
      return operation;
    }
    let current = operation;
    for (let attempt = 0; attempt < 180; attempt += 1) {
      onUpdate(current);
      await new Promise((resolve) => window.setTimeout(resolve, Math.min(1000 + attempt * 50, 3000)));
      const response = await apiFirst([`/api/v1/jobs/${encodeURIComponent(operation.id)}`, `/api/v1/operations/${encodeURIComponent(operation.id)}`]);
      current = response?.operation || response;
      if (["succeeded", "failed", "cancelled"].includes(current?.status)) {
        onUpdate(current);
        const terminalError = operationTerminalError(current);
        if (terminalError) throw terminalError;
        return current;
      }
    }
    throw new ApiError("The operation is still running. Check the VM page for progress.", 408, "operation_timeout");
  }

  function setLiveState(kind, label) {
    const dot = $("#live-indicator");
    const text = $("#live-label");
    if (dot) dot.className = `h-1.5 w-1.5 rounded-full ${kind === "live" ? "bg-emerald-300" : kind === "error" ? "bg-rose-300" : "bg-amber-300"}`;
    if (text) text.textContent = label;
  }

  function initGlobalUi() {
    if (!["login", "public-status", "public-vnc", "error"].includes(page)) {
      api("/api/v1/auth/me").then((payload) => {
        const auth = payload?.data || payload || {};
        state.auth = auth;
        const username = auth.admin?.username || "Admin";
        setText("#account-username", username);
        setText("#account-initial", username.slice(0, 1).toUpperCase());
      }).catch(() => {});
    }
    const sidebar = $("#sidebar");
    const backdrop = $("#mobile-backdrop");
    const sidebarTrigger = $("[data-open-sidebar]");
    const toggleSidebar = (open) => {
      sidebar?.classList.toggle("-translate-x-full", !open);
      backdrop?.classList.toggle("hidden", !open);
      sidebarTrigger?.setAttribute("aria-expanded", String(open));
    };
    sidebarTrigger?.addEventListener("click", () => toggleSidebar(true));
    $$('[data-close-sidebar]').forEach((element) => element.addEventListener("click", () => toggleSidebar(false)));

    const navKey = page.startsWith("vm-") ? "vms" : page;
    const activeLink = $(`[data-nav='${CSS.escape(navKey)}']`);
    activeLink?.classList.add("nav-link-active");
    activeLink?.setAttribute("aria-current", navKey === page ? "page" : "location");

    const accountTrigger = $("[data-account-trigger]");
    const accountMenu = $("[data-account-menu]");
    accountTrigger?.addEventListener("click", () => {
      const open = accountMenu?.classList.toggle("hidden") === false;
      accountTrigger.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", (event) => {
      if (accountMenu && !accountMenu.classList.contains("hidden") && !accountMenu.contains(event.target) && !accountTrigger?.contains(event.target)) {
        accountMenu.classList.add("hidden");
        accountTrigger?.setAttribute("aria-expanded", "false");
      }
    });
    $("[data-logout]")?.addEventListener("click", async () => {
      try { await api("/api/v1/auth/logout", { method: "POST", body: {} }); } catch { /* session is cleared locally by navigation too */ }
      location.assign("/login");
    });

    $$('[data-toggle-input]').forEach((button) => button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.toggleInput);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.setAttribute("aria-pressed", String(show));
      if (button.textContent.trim() === "Show" || button.textContent.trim() === "Hide") button.textContent = show ? "Hide" : "Show";
    }));
    $$('[data-generate-password]').forEach((button) => button.addEventListener("click", () => {
      const input = document.getElementById(button.dataset.generatePassword);
      if (!input) return;
      input.value = randomPassword();
      input.type = "text";
      input.dispatchEvent(new Event("input", { bubbles: true }));
      copyText(input.value, "Generated password copied");
    }));
    $$('[data-refresh-page]').forEach((button) => button.addEventListener("click", () => location.reload()));

    const commandDialog = $("#command-dialog");
    const commandInput = $("#command-input");
    const commandTrigger = $("[data-command-trigger]");
    const results = $("#command-results");
    if (!commandDialog || !commandInput || !commandTrigger || !results) return;
    const commands = [
      ["Overview", "/overall", "Host health, monitoring and capacity"],
      ["Virtual machines", "/vms", "Guest inventory"],
      ["Create VM", "/vms/create", "Provision a new guest"],
      ["Network", "/network", "IP pools and defaults"],
      ["Images & ISOs", "/isos", "Installation library"],
      ["Applications", "/applications", "Application marketplace"],
      ["Activity logs", "/logs", "Audit and abuse records"],
      ["Settings", "/settings", "Node configuration"],
      ["Storage", "/settings#storage", "Node storage settings"],
      ["Security & account", "/settings#security", "Users and permissions"],
      ["Updates", "/settings#updates", "Check and install signed releases"],
      ["MCP & AI clients", "/settings#mcp", "Codex, Claude, Gemini and Antigravity"],
      ["API keys", "/settings#api", "Tokens and permissions"],
      ["API documentation", "/docs", "REST API reference"],
    ];
    let guests = [];
    let searchStatus = "";
    let request;
    const renderCommands = () => {
      const focused = results.contains(document.activeElement) ? document.activeElement.href : null;
      const terms = commandInput.value.trim().toLowerCase().split(/\s+/);
      const matches = [...commands, ...guests].filter((item) => {
        const text = item.join(" ").toLowerCase();
        return terms.every((term) => text.includes(term));
      });
      results.replaceChildren();
      for (const [name, href, description] of matches) {
        const link = document.createElement("a");
        link.href = href;
        const label = document.createElement("strong");
        label.textContent = name;
        const detail = document.createElement("span");
        detail.textContent = description;
        link.append(label, detail);
        results.append(link);
        if (link.href === focused) link.focus({ preventScroll: true });
      }
      if (!matches.length) {
        const message = document.createElement("p");
        message.className = "px-3 py-5 text-center text-sm text-slate-500";
        message.textContent = searchStatus || "No matching pages or virtual machines";
        results.append(message);
      }
      setText("#command-status", searchStatus || `${matches.length} result${matches.length === 1 ? "" : "s"}`);
    };
    commandTrigger.addEventListener("click", async () => {
      if ($("dialog[open]")) return;
      commandInput.value = "";
      searchStatus = "Loading virtual machines…";
      renderCommands();
      commandDialog.showModal();
      commandInput.focus();
      const controller = new AbortController();
      request = controller;
      try {
        const response = await api("/api/v1/vms", { timeoutMs: 10000, signal: controller.signal });
        if (controller.signal.aborted) return;
        guests = listPayload(response).items.map(normalizeVm).map((vm) => {
          const addresses = [...vm.publicV4, ...vm.publicV6, ...vm.privateV4, ...vm.privateV6];
          return [vm.name, `/vms/${encodeURIComponent(vm.id)}`, ["VM", vm.state, ...addresses].join(" · "), vm.hostname, ...vm.tags];
        });
        searchStatus = "";
      } catch (error) {
        if (controller.signal.aborted) return;
        searchStatus = error.status === 403 ? "Page search only" : "VM search unavailable";
      }
      renderCommands();
    });
    commandDialog.addEventListener("close", () => {
      request?.abort();
      guests = [];
      results.replaceChildren();
      commandInput.value = "";
    });
    results.addEventListener("click", (event) => { if (event.target.closest("a")) commandDialog.close(); });
    commandInput.addEventListener("input", renderCommands);
    commandDialog.addEventListener("keydown", (event) => {
      if (event.isComposing) return;
      if (event.key === "Enter" && event.target === commandInput) {
        event.preventDefault();
        $("a", results)?.click();
      }
      if (!["ArrowUp", "ArrowDown"].includes(event.key)) return;
      event.preventDefault();
      const options = [commandInput, ...$$("a", results)];
      const delta = event.key === "ArrowDown" ? 1 : -1;
      const current = Math.max(0, options.indexOf(document.activeElement));
      options[(current + delta + options.length) % options.length].focus();
    });
    document.addEventListener("keydown", (event) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k" && !$("dialog[open]")) {
        event.preventDefault();
        commandTrigger.click();
      }
    });
  }

  async function initLogin() {
    const form = $("#login-form");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const errorBox = $("#login-error");
      errorBox?.classList.add("hidden");
      if (!form.reportValidity()) return;
      const submit = $("button[type='submit']", form);
      const original = submit?.innerHTML;
      if (submit) { submit.disabled = true; submit.textContent = "Signing in…"; }
      try {
        const body = formObject(form);
        const response = await api("/api/v1/auth/login", { method: "POST", body });
        if (response?.requires_totp || response?.mfa_required) {
          $("#totp-field")?.classList.remove("hidden");
          $("#login-totp")?.setAttribute("required", "");
          $("#login-totp")?.focus();
          if (response?.challenge_id) form.dataset.challengeId = response.challenge_id;
          return;
        }
        location.assign(response?.redirect || "/overall");
      } catch (error) {
        if (errorBox) {
          errorBox.textContent = error.message || "Sign in failed.";
          errorBox.classList.remove("hidden");
          errorBox.focus();
        }
      } finally {
        if (submit) { submit.disabled = false; submit.innerHTML = original; }
      }
    });
  }

  function extractHost(payload) {
    return payload?.host || payload?.data || payload || {};
  }

  function extractMetrics(payload) {
    return payload?.metrics || payload?.data || payload || {};
  }

  function drawHostChart(metrics) {
    const samples = asArray(metrics.samples || metrics.history);
    const timestamps = samples.map(item => item.sampled_at);
    const mode = $("#performance-series").value;
    const throughput = mode === "network" || mode === "disk";
    const lines = mode === "network"
      ? [["Receive", item => item.network_rx_bps], ["Transmit", item => item.network_tx_bps]]
      : mode === "disk"
        ? [["Read", item => item.disk_read_bps], ["Write", item => item.disk_write_bps]]
        : [["CPU", item => item.cpu_pct ?? item.cpu_percent],
           ["Memory", item => item.memory_pct ?? item.ram_pct ?? (item.memory_total_bytes ? item.memory_used_bytes * 100 / item.memory_total_bytes : null)]];
    renderChart($("#performance-chart"), lines.map(([label, read]) => ({ label, values: samples.map(read) })), {
      label: `Host ${lines.map(([label]) => label).join(" and ")} history`, timestamps,
      max: throughput ? undefined : 100, formatY: throughput ? byteRate : value => percent(value, 1),
    });
    const rangeLabel = { "1h": "Last hour", "24h": "Last 24 hours", "7d": "Last 7 days" }[state.overallRange];
    setText("#performance-summary", samples.length
      ? `${rangeLabel} · ${samples.length.toLocaleString()} sample${samples.length === 1 ? "" : "s"} · Latest ${dateTime(timestamps.at(-1))}`
      : `${rangeLabel} · Waiting for metrics`);
  }

  async function loadOverall(range = state.overallRange || "24h") {
    const generation = state.overviewRequest = (state.overviewRequest || 0) + 1;
    state.overallRange = range;
    for (const button of $$("[data-range]")) button.setAttribute("aria-pressed", String(button.dataset.range === range));
    setLiveState("connecting", "Updating");
    const read = path => api(path, { timeoutMs: 15000 });
    const responses = await Promise.allSettled([
      read("/api/v1/host"), read(`/api/v1/host/metrics?range=${encodeURIComponent(range)}`),
      read("/api/v1/vms"), read("/api/v1/jobs?limit=6"), read("/api/v1/audit?limit=6"),
    ]);
    if (generation !== state.overviewRequest) return;
    const [hostResult, metricsResult, vmResult, jobsResult, auditResult] = responses;
    const host = extractHost(hostResult.value);
    const metrics = extractMetrics(metricsResult.value);
    const vms = listPayload(vmResult.value).items.map(normalizeVm);
    const hostname = host.hostname || host.node_name || "Local node";
    const detectedAt = host.detected_at || host.updated_at;
    setText("#overview-subtitle", [hostname, host.primary_ip || host.listen_address,
      metrics.sampled_at ? `Sampled ${relativeTime(metrics.sampled_at)}` : ""].filter(Boolean).join(" · "));
    setText("#sidebar-node-name", hostname);

    const cpu = metrics.cpu || {};
    const memory = metrics.memory || {};
    const disk = metrics.storage || {};
    const network = metrics.network || {};
    const memTotal = memory.total_bytes || host.ram_total_bytes;
    const memPct = memory.usage_pct ?? (memTotal && memory.used_bytes != null ? memory.used_bytes * 100 / memTotal : null);
    const diskPct = disk.usage_pct ?? (disk.total_bytes ? disk.used_bytes * 100 / disk.total_bytes : null);
    function metric(key, value, detail) {
      setText(`#metric-${key}`, value == null ? "—" : percent(value, 1));
      setProgress(`#metric-${key}-bar`, value);
      setText(`#metric-${key}-detail`, value == null ? "Awaiting sample" : detail);
    }
    metric("cpu", cpu.usage_pct ?? metrics.cpu_pct, host.cpu_threads ? `${host.cpu_cores ?? "—"} cores · ${host.cpu_threads} threads` : "CPU load");
    metric("memory", memPct, `${bytes(memory.used_bytes)} of ${bytes(memTotal)}`);
    metric("storage", diskPct, `${bytes(disk.used_bytes)} of ${bytes(disk.total_bytes)}`);
    setText("#metric-network", network.rx_bps == null || network.tx_bps == null ? "—" : bitsPerSecond((network.rx_bps + network.tx_bps) * 8));
    setText("#metric-rx", network.rx_bps == null ? "—" : byteRate(network.rx_bps));
    setText("#metric-tx", network.tx_bps == null ? "—" : byteRate(network.tx_bps));

    function allocation(key, used, total, format = String) {
      const value = used == null || total == null ? "—" : total === 0 ? "Not configured" : `${format(used)} / ${format(total)}`;
      setText(`#capacity-${key}`, value);
      setProgress(`#capacity-${key}-bar`, total ? used * 100 / total : 0);
    }
    allocation("cpu", host.allocated_vcpus, host.schedulable_vcpus ?? host.cpu_threads);
    allocation("memory", host.allocated_ram_bytes, host.schedulable_memory_bytes ?? memTotal, bytes);
    allocation("ips", host.ip_capacity?.used, host.ip_capacity?.total);
    const count = (...keys) => vmResult.status === "rejected" ? "—" : vms.filter(vm => keys.includes(statusInfo(vm.state).key)).length;
    setText("#vm-running", count("running"));
    setText("#vm-stopped", count("stopped"));
    setText("#vm-issues", count("error", "locked"));
    $("#vm-issues").classList.toggle("text-rose-300", count("error", "locked") > 0);

    state.hostMetrics = metrics;
    drawHostChart(metrics);
    const services = asArray(host.services || metrics.services);
    const healthy = service => [true, "healthy", "running", "active", "ok"].includes(service.healthy ?? service.status);
    const unhealthy = services.filter(service => !healthy(service)).length;
    const summary = !services.length ? "Unavailable" : unhealthy ? `${unhealthy} issue${unhealthy === 1 ? "" : "s"}` : "All healthy";
    setText("#service-health-summary", summary);
    $("#service-health-summary").className = `badge ${!services.length ? "text-slate-500" : unhealthy ? "text-rose-300" : "text-emerald-300"}`;
    $("#service-list").innerHTML = services.map(service => {
      const ok = healthy(service);
      return `<li><span class="feed-dot ${ok ? "text-emerald-300" : "text-rose-300"}"></span>
        <span class="min-w-0 flex-1 truncate">${escapeHtml(service.name || service.service)}</span>
        <span class="feed-state ${ok ? "text-emerald-300" : "text-rose-300"}">${ok ? "Healthy" : escapeHtml(service.message || service.status || "Issue")}</span></li>`;
    }).join("") || '<li class="text-slate-500">No service checks reported.</li>';
    const nodeDot = $("#sidebar-health-dot");
    if (nodeDot) nodeDot.className = `h-2 w-2 shrink-0 rounded-full ${!services.length ? "bg-amber-300" : unhealthy ? "bg-rose-300" : "bg-emerald-300"}`;
    setText("#sidebar-node-meta", summary);

    const names = new Map(vms.map(vm => [vm.id, vm.name]));
    const eventTime = item => item.created_at || item.occurred_at || item.timestamp;
    const activity = [...listPayload(jobsResult.value).items, ...listPayload(auditResult.value).items]
      .sort((a, b) => eventTime(b) - eventTime(a)).slice(0, 5);
    $("#activity-list").innerHTML = activity.map(item => {
      const resource = item.resource_id || item.vm_id;
      const context = names.get(resource) || resource || item.actor_type || "System";
      const result = item.status || (item.success === false ? "failed" : "success");
      const color = ["failed", "cancelled"].includes(result) ? "text-rose-300" : ["succeeded", "success"].includes(result) ? "text-emerald-300" : "text-orbit-300";
      return `<li><span class="feed-dot ${color}"></span>
        <span class="feed-event truncate">${escapeHtml(item.kind || item.action || item.title)}</span>
        <span class="feed-resource truncate" title="${escapeHtml(context)}">${escapeHtml(context)}</span>
        <span class="feed-state capitalize ${color}">${escapeHtml(result)}</span>
        <time title="${escapeHtml(dateTime(eventTime(item)))}">${escapeHtml(relativeTime(eventTime(item)))}</time></li>`;
    }).join("") || '<li class="text-slate-500">No activity available.</li>';

    const facts = [
      ["Hostname", host.hostname],
      ["Listen address", host.listen_address ? [host.listen_address, host.listen_port].filter(Boolean).join(":") : host.primary_ip],
      ["Processor", host.cpu_model],
      ["Physical memory", memTotal ? bytes(memTotal) : null],
      ["Public addresses", asArray(host.ip_addresses).filter(item => item.scope === "public").map(item => item.address).join(", ") || host.primary_ip],
      ["Network interface", host.public_interface || network.interface],
      ["Virtualization", host.hypervisor?.backend || (host.kvm_available ? "KVM available" : host.kvm_available === false ? "KVM unavailable" : null)],
      ["Kernel", host.kernel_version || host.kernel || host.operating_system],
    ];
    $("#host-facts").innerHTML = facts.map(([label, value]) => `<div class="min-w-0"><dt class="text-xs text-slate-500">${label}</dt><dd class="mt-1 break-words text-sm">${escapeHtml(value || "—")}</dd></div>`).join("");
    setText("#host-detected-at", detectedAt ? `Detected ${dateTime(detectedAt)}` : "");
    const errors = responses.flatMap((result, i) => result.status === "rejected" ?
      [`${["Host inventory", "Metrics", "VM inventory", "Jobs", "Audit log"][i]} unavailable · ${result.reason.message}${result.reason.requestId ? " · " + result.reason.requestId : ""}`] : []);
    const alerts = asArray(host.alerts || metrics.alerts).map(item => [item.title, item.message].filter(Boolean).join(" · "));
    $("#overview-alerts").innerHTML = [...errors, ...alerts].map(text => `<p role="alert" class="panel break-words p-3 text-sm text-rose-300">${escapeHtml(text)}</p>`).join("");
    if (errors.length) setLiveState("error", errors.length === responses.length ? "Unavailable" : "Partial data");
    else if (!metrics.sampled_at || Date.now() / 1000 - metrics.sampled_at > 300) setLiveState("connecting", metrics.sampled_at ? "Stale" : "Awaiting sample");
    else setLiveState("live", "Updated");
  }

  async function initOverall() {
    const refresh = range => loadOverall(range).catch(error => {
      setLiveState("error", "Unavailable");
      toast(error.message, "error", error.requestId);
    });
    $("[data-overview-refresh]").addEventListener("click", () => refresh());
    for (const button of $$("[data-range]")) button.addEventListener("click", () => refresh(button.dataset.range));
    $("#performance-series").addEventListener("change", () => drawHostChart(state.hostMetrics || {}));
    await refresh();
  }


  async function initLogs() {
    const audit = $("#audit-log-body");
    const reports = $("#abuse-log-body");
    const older = $("[data-load-more-audit]");
    let auditGeneration = 0;
    let reportGeneration = 0;
    let items = [];
    let filters = {};
    const errorText = error => error.message + (error.requestId ? ` · Request ${error.requestId}` : "");
    const short = text => `<div class="max-w-48 whitespace-normal break-all font-mono text-xs">${escapeHtml(text || "—")}</div>`;
    const time = value => `<td data-sort-value="${finite(value)}">${escapeHtml(dateTime(value))}</td>`;

    async function loadAudit(append = false) {
      const generation = ++auditGeneration;
      if (!append) {
        filters = { type: $("#log-resource-type").value.trim(), id: $("#log-resource-id").value.trim(), result: $("#log-result").value };
        audit.innerHTML = '<tr><td colspan="7">Loading activity…</td></tr>';
        items = [];
      }
      older.disabled = true;
      const params = new URLSearchParams({ limit: "100" });
      if (filters.type) params.set("resource_type", filters.type);
      if (filters.id) params.set("resource_id", filters.id);
      // The API cursor must point to the last raw record even if all 100 records were filtered out.
      if (append && items.length) params.set("before_id", items.at(-1).id);
      try {
        const payload = await api(`/api/v1/audit?${params}`, { timeoutMs: 15000 });
        if (generation !== auditGeneration) return;
        const next = listPayload(payload).items;
        items.push(...next);
        const displayed = items.filter(item => !filters.result || (filters.result === "success") === item.success);
        $("#older-audit-wrap").hidden = next.length < 100;
        setText("#audit-count", `${displayed.length} matching · ${items.length} loaded`);
        audit.innerHTML = displayed.map(item => `<tr>${time(item.occurred_at)}
          <td>${escapeHtml(item.action)}</td><td>${short([item.actor_type, item.actor_id].filter(Boolean).join(":") || "system")}</td>
          <td>${short([item.resource_type, item.resource_id].filter(Boolean).join(":"))}</td><td>${short(item.source_ip)}</td>
          <td>${item.success ? '<span class="text-emerald-300">Success</span>' : '<span class="text-rose-300">Failed</span>'}</td>
          <td>${short(item.request_id)}</td></tr>`).join("") || '<tr><td colspan="7">No matching activity in the loaded records.</td></tr>';
        setLiveState("live", "Updated");
      } catch (error) {
        if (generation !== auditGeneration) return;
        setLiveState("error", "Unavailable");
        if (append) toast(error.message, "error", error.requestId);
        else {
          setText("#audit-count", "Unavailable");
          $("#older-audit-wrap").hidden = true;
          audit.innerHTML = `<tr><td colspan="7" role="alert" class="text-rose-300">${escapeHtml(errorText(error))}</td></tr>`;
        }
      } finally { if (generation === auditGeneration) older.disabled = false; }
    }

    async function loadReports() {
      const generation = ++reportGeneration;
      try {
        const params = new URLSearchParams({ limit: "100", unresolved_only: String($("#open-reports").checked) });
        const payload = await api(`/api/v1/network/abuse-records?${params}`, { timeoutMs: 15000 });
        if (generation !== reportGeneration) return;
        reports.innerHTML = listPayload(payload).items.map(item => {
          const resolved = item.resolved_at != null;
          const address = item.address || item.ip_address || "—";
          const reporter = [item.reporter, item.provider_reference].filter(Boolean).join(" · ") || "—";
          return `<tr>${time(item.observed_at || item.reported_at)}
            <td>${short(address)}</td><td>${short(item.vm_id)}</td>
            <td>${escapeHtml(item.category)} · ${finite(item.severity)}/10</td><td>${escapeHtml(reporter)}</td>
            <td><div class="w-64 whitespace-normal break-words">${escapeHtml(item.summary)}</div></td>
            <td>${resolved ? `<div class="w-48 whitespace-normal break-words text-emerald-300">Resolved · ${escapeHtml(item.resolution)}</div>` : "Open"}</td>
            <td>${resolved ? "" : `<button type="button" class="btn-secondary" data-resolve-abuse="${escapeHtml(item.id)}" data-address="${escapeHtml(address)}">Resolve</button>`}</td></tr>`;
        }).join("") || '<tr><td colspan="8">No abuse reports found.</td></tr>';
      } catch (error) {
        if (generation === reportGeneration) reports.innerHTML = `<tr><td colspan="8" role="alert" class="text-rose-300">${escapeHtml(errorText(error))}</td></tr>`;
      }
    }

    function refresh() { return Promise.all([loadAudit(), loadReports()]); }
    $("[data-refresh-logs]").addEventListener("click", refresh);
    older.addEventListener("click", () => loadAudit(true));
    $("#audit-filters").addEventListener("submit", event => { event.preventDefault(); loadAudit(); });
    $("#audit-filters").addEventListener("reset", () => queueMicrotask(() => loadAudit()));
    $("#open-reports").addEventListener("change", loadReports);
    $("[data-record-abuse]").addEventListener("click", () => $("#report-dialog").showModal());
    for (const button of $$("[data-close-report]")) button.addEventListener("click", () => button.closest("dialog").close());
    reports.addEventListener("click", event => {
      const button = event.target.closest("[data-resolve-abuse]");
      if (!button) return;
      const form = $("#abuse-resolution-form");
      form.reset();
      form.dataset.id = button.dataset.resolveAbuse;
      setText('[role="alert"]', "", form);
      setText("#resolution-message", `Close the report for ${button.dataset.address}. Network enforcement remains unchanged.`);
      $("#resolution-dialog").showModal();
    });
    for (const form of $$("#abuse-record-form, #abuse-resolution-form")) {
      const resolving = form.id === "abuse-resolution-form";
      const dialog = form.closest("dialog");
      const submit = $('button[type="submit"]', form);
      dialog.addEventListener("cancel", event => { if (submit.disabled) event.preventDefault(); });
      form.addEventListener("submit", async event => {
        event.preventDefault();
        if (submit.disabled) return;
        const fields = formObject(form);
        const payload = resolving ? { resolution: fields.resolution.trim() } : {
          address: fields.address.trim(), vm_id: fields.vm_id.trim() || null, category: fields.category,
          severity: finite(fields.severity), summary: fields.summary.trim(), reporter: fields.reporter.trim() || null,
          provider_reference: fields.provider_reference.trim() || null, observed_at: null, metadata: {},
        };
        const suffix = resolving ? `/${encodeURIComponent(form.dataset.id)}/resolve` : "";
        setText('[role="alert"]', "", form);
        submit.disabled = $("[data-close-report]", form).disabled = true;
        try {
          await api(`/api/v1/network/abuse-records${suffix}`, { method: "POST", body: payload });
          form.reset();
          dialog.close();
          toast(resolving ? "Abuse report resolved" : "Abuse report recorded", "success");
          await refresh();
        } catch (error) { setText('[role="alert"]', errorText(error), form); }
        finally { submit.disabled = $("[data-close-report]", form).disabled = false; }
      });
    }
    await refresh();
  }


  async function initVms() {
    await window.VexaInventory({
      $, $$, api, bytes, byteRate, clamp, confirmAction, copyText, escapeHtml, followOperation,
      listPayload, normalizeVm, percent, randomUuid, setLiveState, setText, statusBadge, statusInfo, toast,
    });
  }

  function imageLabel(image) {
    return image.name || image.display_name || image.slug || image.filename || "Unnamed image";
  }

  // Use only local, known assets. A generic family like "linux" can still
  // have a more specific distribution in the image name or filename.
  const imageBrands = [
    ["mikrotik", /\b(?:mikro ?tik|router ?os|chr)\b/],
    ["windows", /\b(?:windows(?:server)?|win(?:srv|server|pe)?|virtio ?win|w ?(?:10|11|2k ?\d+))\b/],
    ["ubuntu", /\bubuntu(?:server|desktop)?\b/],
    ["debian", /\bdebian\b/],
    ["almalinux", /\balma(?: ?linux)?\b/],
    ["rockylinux", /\brocky(?: ?linux)?\b/],
    ["centos", /\bcent ?os(?:stream)?\b/],
    ["fedora", /\bfedora\b/],
    ["redhat", /\b(?:rhel|red ?hat)\b/],
    ["opensuse", /\bopen ?suse\b/],
    ["suse", /\b(?:suse|sles)\b/],
    ["alpinelinux", /\balpine(?: ?linux)?\b/],
    ["archlinux", /\barch(?: ?linux)?\b/],
    ["kalilinux", /\bkali(?: ?linux)?\b/],
    ["linuxmint", /\blinux ?mint\b/],
    ["nixos", /\bnix ?os\b/],
    ["freebsd", /\bfree ?bsd\b/],
    ["openbsd", /\bopen ?bsd\b/],
    ["openwrt", /\bopen ?wrt\b/],
    ["pfsense", /\bpf ?sense\b/],
    ["opnsense", /\bopn ?sense\b/],
    ["truenas", /\btrue ?nas\b/],
    ["proxmox", /\bproxmox\b/],
  ];

  function imageLogo(image) {
    const file = String(image.filename || image.local_path || image.path || "").split(/[/\\]/).pop();
    const remoteFile = String(image.source_url || "").split(/[?#]/)[0].split("/").pop();
    let brand = "disc";
    for (const value of [image.os_family, image.name, image.slug, file, remoteFile]) {
      if (!value) continue;
      const text = String(value).toLowerCase().replace(/[^a-z0-9]+/g, " ").replace(/([a-z])(?=\d)/g, "$1 ");
      const match = imageBrands.find(([, pattern]) => pattern.test(text));
      if (match) { brand = match[0]; break; }
      if (/\blinux\b/.test(text)) brand = "linux";
    }
    return `<img src="/static/images/os/${brand}.svg" data-os-logo="${brand}" width="28" height="28" alt="" class="shrink-0 rounded bg-white p-1">`;
  }

  function imageMode(image) {
    return String(image.provisioning_mode || image.install_mode || (image.supports_cloud_init ? "cloud-init" : "manual")).replaceAll("_", "-");
  }

  function isManualInstallImage(image) {
    return imageMode(image || {}).startsWith("manual");
  }

  function isApplianceImage(image = {}) {
    const family = String(image.os_family || "").toLowerCase();
    return family.includes("routeros") || image.metadata?.preconfigured_appliance === true;
  }

  function isReadyImage(image) {
    if (String(image.os_family || "").toLowerCase() === "virtio-win") return false;
    if (!(image.enabled ?? true)) return false;
    if (typeof image.available === "boolean") return image.available;
    return ["ready", "available"].includes(image.status || image.state)
      || Boolean(image.local_path || image.path);
  }

  function guestAdministratorDefault(image = {}) {
    const family = String(image.os_family || "").toLowerCase();
    if (family.includes("windows")) return "Administrator";
    if (family.includes("routeros") || family.includes("mikrotik")) return "vexa-admin";
    return "root";
  }

  function updateCreateAdministratorDefault(form, image) {
    const username = form?.elements?.username;
    if (!username || username.dataset.userEdited === "true") return;
    username.value = guestAdministratorDefault(image);
    username.dataset.imageDefault = "true";
  }

  function updateCreateAccessMode(form) {
    const image = state.images.find((item) => String(item.id || item.slug) === String(form.elements.image_id?.value));
    const manual = Boolean(image && isManualInstallImage(image));
    const appliance = Boolean(image && isApplianceImage(image));
    const builtinRouterTools = appliance;
    const interactiveAccess = manual;
    updateCreateAdministratorDefault(form, image);
    const access = $("#create-automated-access");
    access?.classList.toggle("hidden", interactiveAccess);
    const accessNotice = $("#create-manual-access-notice");
    accessNotice?.classList.toggle("hidden", !interactiveAccess);
    if (accessNotice) accessNotice.textContent = "Set the administrator account in the installer through VNC. No password will be sent to the host.";
    $$('input, textarea, button', access).forEach((control) => control.toggleAttribute("disabled", interactiveAccess));
    const password = $("#create-password");
    if (password) {
      password.required = !interactiveAccess;
      if (interactiveAccess) password.value = "";
    }
    const tools = image?.guestTools || image?.guest_tools || {};
    const guestTools = $("#create-guest-tools");
    const guestToolsReady = !interactiveAccess && !builtinRouterTools && tools.supported === true && tools.artifact_available === true;
    if (guestTools) {
      guestTools.disabled = builtinRouterTools || !guestToolsReady;
      if (builtinRouterTools) guestTools.checked = true;
      else if (!guestToolsReady) guestTools.checked = false;
    }
    const toolsMessage = manual
      ? "Guest Tools cannot be injected into a manual installer."
      : builtinRouterTools
        ? "Vexa RouterOS integration is enabled automatically. It uses QGA for networking and a host-only REST link to create the secure administrator account."
      : guestToolsReady
        ? `Available for ${tools.platform || "this image"}; installation is opt-in.`
        : tools.reason || "No verified Guest Tools artifact is available for this image.";
    setText("#create-guest-tools-status", toolsMessage);
    window.VexaHardware.setImage(image);
    window.VexaProvision.setImage(image);
    document.dispatchEvent(new CustomEvent("vexa:image", { detail: image }));
  }

  function renderCreateImages(images) {
    const grid = $("#create-image-grid");
    if (!grid) return;
    const query = $("#image-search")?.value.trim().toLowerCase() || "";
    const selected = $('input[name="image_id"]:checked', grid)?.value;
    const initial = selected || images.find(isReadyImage)?.id;
    grid.innerHTML = images.map(image => {
      const ready = isReadyImage(image);
      const tools = image.guestTools || {};
      const info = [image.version, image.architecture].filter(Boolean).join(" · ");
      const detail = [imageMode(image), tools.supported && tools.artifact_available ? "Guest Tools ready" : ""].filter(Boolean).join(" · ");
      return `<label class="builder-image"><input type="radio" name="image_id" value="${escapeHtml(image.id)}" ${ready && String(image.id) === String(initial) ? "checked" : ""} ${ready ? "" : "disabled"}>
        ${imageLogo(image)}
        <span><strong>${escapeHtml(imageLabel(image))}</strong><small class="builder-hint">${escapeHtml(info)}</small></span>
        <span class="builder-hint">${ready ? escapeHtml(detail) : "Unavailable"}</span></label>`;
    }).join("");
    filterCreateImages(query);
    updateCreateAccessMode($("#vm-create-form"));
  }

  // A filter must never switch the OS, discard the password or alter setup.
  function filterCreateImages(query) {
    let count = 0;
    $$(".builder-image", $("#create-image-grid")).forEach((label, i) => {
      const image = state.images[i];
      const match = [imageLabel(image), image.slug, image.os_family, image.version, image.architecture]
        .join(" ").toLowerCase().includes(query);
      label.classList.toggle("hidden", !match);
      if (match) count++;
    });
    $("#create-images-empty").classList.toggle("hidden", count > 0);
    const selected = $('.builder-image.hidden input:checked');
    const hiddenImage = state.images.find(item => String(item.id) === selected?.value);
    setText("#create-filter-selection", hiddenImage ? "Current selection outside filter · " + imageLabel(hiddenImage) : "");
  }

  function selectedReinstallIsManual(select) {
    return String(select?.selectedOptions?.[0]?.dataset.installMode || "").startsWith("manual");
  }

  function selectedReinstallIsAppliance(select) {
    return String(select?.selectedOptions?.[0]?.dataset.osFamily || "").toLowerCase().includes("routeros");
  }

  function updateReinstallPasswordMode(select, root, requiredForAutomatic) {
    const manual = selectedReinstallIsManual(select);
    const interactiveAccess = manual;
    const field = $('[data-reinstall-password]', root);
    const input = $('input[name="password"]', field);
    field?.classList.toggle("hidden", interactiveAccess);
    const notice = $('[data-manual-password-notice]', root);
    notice?.classList.toggle("hidden", !interactiveAccess);
    if (notice) notice.textContent = "Manual installers set credentials interactively through VNC. The old stored password is removed only after the reinstall succeeds.";
    if (input) {
      input.disabled = interactiveAccess;
      input.required = !interactiveAccess && requiredForAutomatic;
      if (interactiveAccess) input.value = "";
    }
  }

  function updateReinstallGuestToolsMode(select, root, vm = {}) {
    const checkbox = $('input[name="install_guest_tools"]', root);
    if (!checkbox) return;
    const image = state.images.find((item) => String(item.id || item.slug) === String(select?.value));
    const tools = image?.guestTools || image?.guest_tools || {};
    const builtinRouterTools = Boolean(isApplianceImage(image));
    const ready = Boolean(image && !builtinRouterTools && tools.supported && tools.artifact_available && !isManualInstallImage(image));
    checkbox.disabled = builtinRouterTools || !ready;
    if (builtinRouterTools) checkbox.checked = true;
    else if (!ready) checkbox.checked = false;
    const removing = Boolean(vm.guest_tools?.enabled && !ready);
    setText("[data-reinstall-tools-status]", builtinRouterTools
      ? "Vexa RouterOS integration uses QGA plus a host-only credential link and is enabled automatically."
      : ready
      ? `Available for ${tools.platform || "this image"}; keep this checked to reinstall Guest Tools.`
      : removing
        ? "This image does not support Vexa Guest Tools. The old tools channel and pending key will be removed only after the reinstall succeeds."
        : tools.reason || "Select a compatible automated image to enable Guest Tools.", root);
  }

  function createStepName(step) {
    return ["", "General", "OS & boot", "Resources", "Network", "Guest setup", "Review"][step] || "";
  }

  function setCreateCapacityError(message) {
    setText("#create-inline-error", message);
    $("#create-inline-error")?.classList.remove("hidden");
  }

  function configureCreateCapacity(host) {
    const legacyCpuCapacity = finite(host.cpu_threads ?? host.cpu_cores) - finite(host.allocated_vcpus);
    const cpuCapacity = Math.min(512, Math.max(0, Math.floor(finite(host.available_vcpus, legacyCpuCapacity))));
    const legacyMemoryAvailable = Math.max(0, finite(host.memory?.available_bytes ?? host.ram_available_bytes ?? host.ram_total_bytes) - (256 * MiB));
    const memoryAvailable = finite(host.available_memory_bytes, legacyMemoryAvailable);
    const ramCapacity = Math.min(16 * 1024 * 1024, Math.max(0, Math.floor(memoryAvailable / (256 * MiB)) * 256));
    const diskCapacity = Math.max(0, Math.floor(Math.max(0, finite(host.storage_free_bytes) - (2 * GiB)) / GiB));
    const policy = host.capacity_policy || {};
    state.createCapacity = { cpu: cpuCapacity, ramMiB: ramCapacity, diskGiB: diskCapacity, cpuRatio: finite(policy.cpu_overcommit_ratio, 1), memoryRatio: finite(policy.memory_overcommit_ratio, 1) };

    const cpu = $("#create-cpu"); const ram = $("#create-ram"); const disk = $("#create-disk");
    if (cpu) { cpu.max = String(Math.max(1, cpuCapacity)); if (cpuCapacity >= 1) cpu.value = String(Math.min(Math.max(1, finite(cpu.value, 1)), cpuCapacity)); }
    if (ram) { ram.max = String(Math.max(256, ramCapacity)); if (ramCapacity >= 256) ram.value = String(Math.min(Math.max(256, finite(ram.value, 512)), ramCapacity)); }
    if (disk) { disk.max = String(Math.max(5, diskCapacity)); if (diskCapacity >= 5) disk.value = String(Math.min(Math.max(5, finite(disk.value, 10)), diskCapacity)); }
  }

  function validateCreateCapacity(form) {
    const capacity = state.createCapacity;
    if (!capacity) return true;
    const requestedCpu = finite($("#create-cpu", form)?.value);
    const requestedRam = finite($("#create-ram", form)?.value);
    const requestedDisk = finite($("#create-disk", form)?.value);
    if (capacity.cpu < 1 || capacity.ramMiB < 256 || capacity.diskGiB < 5) {
      setCreateCapacityError(`This node does not currently have enough schedulable capacity to create a VM (available: ${capacity.cpu} vCPU, ${capacity.ramMiB} MiB RAM, ${capacity.diskGiB} GiB disk).`);
      return false;
    }
    if (requestedCpu > capacity.cpu || requestedRam > capacity.ramMiB || requestedDisk > capacity.diskGiB) {
      setCreateCapacityError(`Requested resources exceed the schedulable node capacity: ${capacity.cpu} vCPU, ${capacity.ramMiB} MiB RAM, ${capacity.diskGiB} GiB disk. Reduce the request or adjust the overcommit policy in Settings.`);
      return false;
    }
    return true;
  }

  function reviewCreateForm(form) {
    const values = formObject(form);
    const image = state.images.find((item) => String(item.id || item.slug) === String(values.image_id));
    const manual = Boolean(image && isManualInstallImage(image));
    const appliance = Boolean(image && isApplianceImage(image));
    const dns = values.dns_mode === "custom" ? splitLines(values.dns_servers) : ["Node defaults"];
    const automaticAddress = preferredPublicIp()?.address;
    const addresses = values.ip_mode === "manual" ? asArray(values.ip_addresses) : [values.ip_mode === "none" ? "Unassigned" : automaticAddress || "No public address available"];
    const rows = [
      ["Virtual machine", `${values.name || "—"} · ${values.hostname || "—"}`],
      ["Image", image ? `${imageLabel(image)} · ${imageMode(image)}` : "Not selected"],
      ["Compute", `${values.cpu || 0} vCPU · ${values.ram_mb || 0} MiB`],
      ["Storage", `${values.disk_gb || 0} GiB · managed qcow2`],
      ["Public addresses", addresses.join(", ")],
      ["Bridge / MAC", [values.bridge || "Node default", values.mac_address || "Generated"].join(" · ")],
      ["Interfaces", window.VexaInterfaces.summary()],
      ["DNS", dns.join(", ")],
      ["Network policy", `${values.port_limit_mbps ? values.port_limit_mbps + " Mbit/s" : "Node speed default"} · ${!values.traffic_quota_gb ? form.elements.traffic_quota_gb?.placeholder || "Node default" : finite(values.traffic_quota_gb) ? `${values.traffic_quota_gb} GiB allowance` : "Unlimited traffic"}`],
      ["Guest access", manual ? "Set interactively in the manual installer through VNC" : `${values.username || guestAdministratorDefault(image)}${splitLines(values.ssh_keys).length ? ` · ${splitLines(values.ssh_keys).length} SSH key(s)` : ""}`],
      ["Vexa Guest Tools", appliance ? "Built-in RouterOS QEMU integration" : values.install_guest_tools ? "Install on first boot" : "Not installed"],
      ["Start policy", [values.start_after_create ? "Start after provisioning" : "Create stopped", values.autostart ? "Autostart on" : "Autostart off"].join(" · ")],
      ["Customer link", values.create_status_link ? "Read only · 7 days" : "None"],
      ["First boot", window.VexaProvision.summary() || "No extra configuration"],
      ["Application", window.VexaApplications.creationSummary()],
      ...window.VexaHardware.summary(),
    ];
    const review = $("#create-review");
    review.innerHTML = rows.map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join("");
  }

  function validateCreateStep(form, step) {
    const panel = $(`[data-create-step='${step}']`, form);
    const fail = (message, field) => {
      if (step !== Number(form.dataset.step)) showCreateStep(form, step);
      if (field) {
        field.closest("details")?.setAttribute("open", "");
        field.focus();
        field.reportValidity();
      }
      setCreateCapacityError(message);
      if (!field) $("#create-inline-error").focus();
      return false;
    };
    for (const field of $$("input:enabled,select:enabled,textarea:enabled", panel)) {
      if (!field.checkValidity()) return fail(field.validationMessage, field);
    }
    try {
      if (step === 2 && !$('input[name="image_id"]:checked:enabled', panel)) return fail("Choose a ready installation image.");
      if (step === 3) {
        if (!validateCreateCapacity(form)) return fail($("#create-inline-error").textContent);
        window.VexaHardware.read();
      }
      if (step === 4) {
        if (form.elements.ip_mode.value === "manual" && !form.elements.ip_addresses.value) return fail("Select a public IP address.");
        if (form.elements.ip_mode.value === "auto" && !preferredPublicIp()) return fail("No public IP available. Select Unassigned to continue without one.");
        if (form.elements.dns_mode.value === "custom" && !splitLines(form.elements.dns_servers.value).length) return fail("Enter a DNS server.");
        quotaUpdate(form.elements.traffic_quota_gb.value);
        window.VexaInterfaces.read();
      }
      if (step === 5) {
        window.VexaProvision.read();
        window.VexaApplications.creationPayload();
      }
    } catch (error) { return fail(error.message); }
    return true;
  }

  function showCreateStep(form, step) {
    const normalized = clamp(step, 1, 6);
    if (normalized === 6) reviewCreateForm(form);
    form.dataset.step = String(normalized);
    $$("[data-create-step]", form).forEach(panel => panel.classList.toggle("hidden", Number(panel.dataset.createStep) !== normalized));
    $$("[data-go-step]", form).forEach(button => {
      if (Number(button.dataset.goStep) === normalized) button.setAttribute("aria-current", "step");
      else button.removeAttribute("aria-current");
    });
    setText("#create-step-label", `Step ${normalized} of 6 · ${createStepName(normalized)}`);
    $("#create-back").classList.toggle("invisible", normalized === 1);
    $("#create-next").classList.toggle("hidden", normalized === 6);
    $("#create-submit").classList.toggle("hidden", normalized !== 6);
    $("#create-submit").disabled = normalized !== 6;
    $("#create-inline-error").classList.add("hidden");
    $("#create-validation-summary").classList.add("hidden");
    $(`[data-create-step='${normalized}'] h2`, form).focus({preventScroll:true});
    form.scrollIntoView({block:"start"});
  }

  async function loadCreateDependencies() {
    const [imagesResult, addressesResult, networksResult, hostResult, settingsResult, hardwareResult] = await Promise.allSettled([
      apiFirst(["/api/v1/isos", "/api/v1/images"]),
      apiFirst(["/api/v1/network/addresses?status=free&limit=1000", "/api/v1/ip-addresses?status=free&limit=1000"]),
      apiFirst(["/api/v1/network/pools?scope=private", "/api/v1/networks?scope=private"]),
      api("/api/v1/host"),
      api("/api/v1/settings"),
      api("/api/v1/hardware/capabilities", { timeoutMs: 12000 }),
    ]);
    state.images = imagesResult.status === "fulfilled" ? listPayload(imagesResult.value).items.map(normalizeImage) : [];
    state.ips = (addressesResult.status === "fulfilled" ? listPayload(addressesResult.value).items : [])
      .map(normalizeIp)
      .filter(isPublicFreeIp)
      .sort((left, right) => Number(left.family === "ipv6") - Number(right.family === "ipv6") || left.address.localeCompare(right.address, undefined, { numeric: true }));
    const networks = (networksResult.status === "fulfilled" ? listPayload(networksResult.value).items : [])
      .filter((network) => String(network.scope || "").toLowerCase() === "private" && network.enabled !== false);
    const host = hostResult.status === "fulfilled" ? extractHost(hostResult.value) : {};
    const settingsPayload = settingsResult.status === "fulfilled" ? settingsResult.value : {};
    const defaults = settingsPayload?.settings?.network || settingsPayload?.data?.network || {};
    const speedInput = $("input[name='port_limit_mbps']"); if (speedInput && defaults.default_port_limit_mbps) speedInput.value = defaults.default_port_limit_mbps;
    const quotaInput = $("input[name='traffic_quota_gb']");
    if (quotaInput && "default_traffic_quota_bytes" in defaults) {
      quotaInput.placeholder = defaults.default_traffic_quota_bytes
        ? `Node default · ${quotaGiB(defaults.default_traffic_quota_bytes)} GiB`
        : defaults.allow_unlimited_traffic ? "Node default · unlimited" : "Enter a positive quota";
    }
    $("#create-images-loading")?.classList.add("hidden");
    setText("#create-auto-address", preferredPublicIp()?.address || "No free public IPs");
    const addressSelect = $("#create-addresses");
    if (addressSelect) {
      addressSelect.innerHTML = state.ips.length
        ? state.ips.map((item, index) => `<option value="${escapeHtml(item.address)}" ${index === 0 ? "selected" : ""}>${escapeHtml(item.address)} · ${escapeHtml(item.pool_name || item.pool || (item.family === "ipv6" ? "IPv6" : "IPv4"))}</option>`).join("")
        : '<option value="" disabled>No free public addresses</option>';
    }
    const bridges = $("#create-bridges");
    for (const network of networks) {
      if (network.bridge && !Array.from(bridges.options).some(o => o.value === network.bridge)) {
        bridges.append(new Option(network.name || network.cidr, network.bridge));
      }
    }
    if (defaults.default_bridge) $("#create-bridge").placeholder = defaults.default_bridge;
    if (hostResult.status === "fulfilled") configureCreateCapacity(host);
    window.VexaHardware.init($("#vm-create-form"), hardwareResult.value);
    renderCreateImages(state.images);
    if (imagesResult.status === "rejected") setText("#create-images-empty", "Image library unavailable. Refresh this page to retry.");
    if (!state.createCapacity) {
      setText("#create-capacity", "Capacity unavailable. Limits will be checked on submission.");
      return;
    }
    const freeCpu = state.createCapacity?.cpu ?? 0;
    const freeRam = (state.createCapacity?.ramMiB ?? 0) * MiB;
    const freeDisk = (state.createCapacity?.diskGiB ?? 0) * GiB;
    const capacity = $("#create-capacity");
    if (capacity) capacity.innerHTML = `<p class="font-normal text-slate-300">Schedulable now</p><dl class="mt-2 space-y-1"><div class="flex justify-between"><dt>vCPU</dt><dd>${Math.max(0, freeCpu) || "—"}</dd></div><div class="flex justify-between"><dt>Memory</dt><dd>${freeRam > 0 ? bytes(freeRam) : "—"}</dd></div><div class="flex justify-between"><dt>Storage</dt><dd>${freeDisk > 0 ? bytes(freeDisk) : "—"}</dd></div><div class="flex justify-between"><dt>Free IPs</dt><dd>${state.ips.length}</dd></div></dl><p class="mt-2 border-t border-white/[.06] pt-2 text-[11px] text-slate-600">CPU ${state.createCapacity.cpuRatio.toFixed(2)}× · RAM ${state.createCapacity.memoryRatio.toFixed(2)}× with VirtIO ballooning</p>`;
  }

  function createPayload(form) {
    const values = formObject(form);
    const image = state.images.find((item) => String(item.id || item.slug) === String(values.image_id));
    const manual = Boolean(image && isManualInstallImage(image));
    const appliance = Boolean(image && isApplianceImage(image));
    const plan = window.VexaProvision.read();
    const manualAddresses = asArray(values.ip_addresses);
    const automaticAddress = preferredPublicIp()?.address;
    return {
      name: String(values.name || "").trim(), hostname: String(values.hostname || "").trim(),
      description: String(values.description || "").trim(), os_family: image?.os_family || "unknown", iso_id: values.image_id || null,
      vcpus: finite(values.cpu), memory_mib: finite(values.ram_mb), disk_gib: finite(values.disk_gb), disk_format: "qcow2",
      firmware: values.firmware || "auto", machine_type: values.machine_type || null,
      bridge: values.bridge || null, tap_name: null, mac_address: values.mac_address || null,
      hardware: window.VexaHardware.read(), interfaces: window.VexaInterfaces.read(),
      ...(plan ? { provisioning: plan } : {}), ...window.VexaApplications.creationPayload(),
      network_limit_mbps: values.port_limit_mbps ? finite(values.port_limit_mbps) : null, ...quotaUpdate(values.traffic_quota_gb),
      root_username: values.username || guestAdministratorDefault(image), guest_agent: Boolean(image?.supports_guest_agent || image?.guest_agent), autostart: Boolean(values.autostart), timezone: null,
      ...(manual ? {} : { password: values.password }), ip_addresses: values.ip_mode === "manual" ? manualAddresses : (values.ip_mode === "auto" && automaticAddress ? [automaticAddress] : []), start: Boolean(values.start_after_create),
      dns_servers: values.dns_mode === "custom" ? splitLines(values.dns_servers) : [],
      install_guest_tools: Boolean(values.install_guest_tools),
      metadata: { owner: String(values.owner || "").trim() || null, tags: splitLines(values.tags), ssh_keys: splitLines(values.ssh_keys), create_status_link: Boolean(values.create_status_link) },
    };
  }

  async function initVmCreate() {
    const form = $("#vm-create-form");
    if (!form) return;
    window.VexaResourceProfiles.init(form, confirmAction);
    form.dataset.step = "1";
    $("#create-name")?.addEventListener("input", (event) => { const hostname = $("#create-hostname"); if (hostname && (!hostname.value || hostname.dataset.derived === "true")) { hostname.value = event.target.value.toLowerCase().replace(/[^a-z0-9.-]/g, "-"); hostname.dataset.derived = "true"; } });
    $("#create-hostname")?.addEventListener("input", () => { $("#create-hostname").dataset.derived = "false"; });
    $("#create-user")?.addEventListener("input", (event) => { event.currentTarget.dataset.userEdited = "true"; });
    $("[data-copy-created-status-link]")?.addEventListener("click", () => copyText($("#create-status-link")?.textContent || "", "Customer link copied"));
    $("#image-search")?.addEventListener("input", event => filterCreateImages(event.target.value.trim().toLowerCase()));
    form.addEventListener("change", (event) => {
      if (event.target.matches('input[name="image_id"]')) updateCreateAccessMode(form);
    });
    $$('input[name="ip_mode"]', form).forEach((radio) => radio.addEventListener("change", () => $("#manual-addresses")?.classList.toggle("hidden", radio.form.elements.ip_mode.value !== "manual")));
    $("#create-dns-mode")?.addEventListener("change", (event) => $("#custom-dns")?.classList.toggle("hidden", event.target.value !== "custom"));
    const navigate = target => {
      if (form.dataset.busy === "true") return;
      if (target > Number(form.dataset.step)) {
        for (let step = 1; step < target; step++) {
          if (!validateCreateStep(form, step)) return;
        }
      }
      showCreateStep(form, target);
    };
    $("#create-next").addEventListener("click", () => navigate(Number(form.dataset.step) + 1));
    $("#create-back").addEventListener("click", () => navigate(Number(form.dataset.step) - 1));
    $$("[data-go-step]", form).forEach(button => button.addEventListener("click", () => navigate(Number(button.dataset.goStep))));
    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (form.dataset.busy === "true") return;
      if (form.dataset.step !== "6") return navigate(Number(form.dataset.step) + 1);
      for (let step = 1; step <= 5; step++) if (!validateCreateStep(form, step)) return;
      const submit = $("#create-submit");
      submit.disabled = true;
      form.dataset.busy = "true";
      $$("[data-go-step]", form).forEach(button => button.disabled = true);
      try {
        const payload = createPayload(form);
        $("#create-progress")?.classList.remove("hidden");
        $("#progress-title").focus();
        $$('[data-create-step]', form).forEach((panel) => panel.classList.add("hidden"));
        $("#create-footer")?.classList.add("hidden");
        const response = await api("/api/v1/vms", { method: "POST", headers: { "Idempotency-Key": randomUuid() }, body: payload });
        form.elements.password.value = "";
        const operation = response?.operation || response?.data?.operation;
        setText("#create-operation-id", operation?.id ? `Operation ${operation.id}` : "");
        const result = await followOperation(response?.data || response, (current) => { setText("#create-progress-message", current.message || current.status || "Provisioning…"); setProgress("#create-progress-bar", current.progress ?? current.progress_percent ?? 10); });
        const vmId = response?.data?.vm?.id || response?.vm?.id || result?.resource_id || result?.result?.vm_id || payload.name;
        setProgress("#create-progress-bar", 100);
        toast("Virtual machine created", "success");
        if (payload.metadata.create_status_link) {
          try {
            const created = await api(`/api/v1/vms/${encodeURIComponent(vmId)}/status-tokens`, { method: "POST", body: { scopes: ["vm:read"], expires_at: null } });
            const url = created?.url || created?.data?.url;
            if (url) {
              setText("#create-progress-message", "Virtual machine created. Copy the one-time customer link before continuing.");
              setText("#create-status-link", url);
              $("#create-status-link-result")?.classList.remove("hidden");
              const open = $("#create-open-vm"); if (open) open.href = `/vms/${encodeURIComponent(vmId)}`;
              return;
            }
          } catch (linkError) {
            toast(`VM created, but its customer link could not be created: ${linkError.message}`, "error", linkError.requestId);
          }
        }
        setText("#create-progress-message", "Virtual machine created. Opening its detail page…");
        window.setTimeout(() => location.assign(`/vms/${encodeURIComponent(vmId)}`), 500);
      } catch (error) {
        $("#create-progress")?.classList.add("hidden");
        delete form.dataset.busy;
        $$("[data-go-step]", form).forEach(button => button.disabled = false);
        showCreateStep(form, 6);
        $("#create-footer")?.classList.remove("hidden");
        const summary = $("#create-validation-summary");
        if (summary) { summary.textContent = `${error.message}${error.requestId ? ` · Request ${error.requestId}` : ""}`; summary.classList.remove("hidden"); summary.focus(); }
        submit.disabled = false;
      }
    });
    try { await loadCreateDependencies(); }
    catch (error) { setCreateCapacityError("Could not load creation settings. Refresh the page to retry."); }
    await window.VexaResourceProfiles.offerReuse(form, state.createCapacity, confirmAction);
  }

  function currentVmId() {
    const parts = location.pathname.split("/").filter(Boolean);
    return parts[0] === "vms" && parts[1] && parts[1] !== "create" ? decodeURIComponent(parts[1]) : "";
  }

  function guestApplyMessage(response, fallback) {
    const result = response?.data?.guest_tools || response?.guest_tools;
    return result?.message || fallback;
  }

  function guestApplyKind(response) {
    const result = response?.data?.guest_tools || response?.guest_tools;
    if (result?.status === "rejected") return "error";
    if (result?.pending) return "info";
    return "success";
  }

  function renderVmReadings(sample) {
    if (!state.currentVm) return;
    const detail = normalizeVm({ ...state.currentVm, metrics: sample || {} });
    setText("#vm-metric-cpu", sample ? percent(detail.cpuPct, 1) : "—");
    setProgress("#vm-metric-cpu-bar", detail.cpuPct);
    setText("#vm-metric-cpu-detail", detail.cpu + " allocated vCPU");
    setText("#vm-metric-ram", sample ? percent(detail.ramPct, 1) : "—");
    setProgress("#vm-metric-ram-bar", detail.ramPct);
    setText("#vm-metric-ram-detail", (sample ? bytes(detail.ramUsed) + " of " : "") + bytes(detail.ramTotal));
    setText("#vm-metric-net", sample ? bitsPerSecond((detail.rxBps + detail.txBps) * 8) : "—");
    setText("#vm-metric-net-detail", sample ? "↓ " + byteRate(detail.rxBps) + " · ↑ " + byteRate(detail.txBps) : "No sample");
    for (const key of ["cpu", "ram"]) $("#vm-metric-" + key + "-bar").parentElement.hidden = !sample;
  }

  function renderVmDetail(vm) {
    const detail = normalizeVm(vm);
    state.currentVm = detail;
    document.title = `${detail.name} · Vexa VM`;
    setText("#vm-title", detail.name);
    const badge = $("#vm-state-badge");
    if (badge) badge.outerHTML = statusBadge(detail.state).replace("<span ", '<span id="vm-state-badge" ');
    const addresses = [...detail.publicV4, ...detail.publicV6];
    const summary = $("#vm-summary");
    if (summary) summary.innerHTML = `<span>${escapeHtml(detail.osName)}${detail.osVersion ? ` ${escapeHtml(detail.osVersion)}` : ""}</span><span class="font-mono text-orbit-300">${escapeHtml(addresses[0] || "No public IP")}</span><span>${detail.cpu} vCPU · ${bytes(detail.ramTotal)} RAM · ${bytes(detail.diskTotal, 0)} disk</span>`;
    const stateKey = statusInfo(detail.state).key;
    const isRunning = stateKey === "running";
    const isPaused = stateKey === "paused";
    const hasDomain = Boolean(vm.libvirt_uuid);
    $$('[data-vm-power="start"]').forEach((button) => button.classList.toggle("hidden", isRunning || isPaused || !hasDomain));
    $$('[data-vm-power="shutdown"]').forEach((button) => button.classList.toggle("hidden", !isRunning || !hasDomain));
    $$('[data-vm-power="suspend"]').forEach((button) => button.classList.toggle("hidden", !isRunning || !hasDomain));
    $$('[data-vm-power="resume"]').forEach((button) => button.classList.toggle("hidden", !isPaused || !hasDomain));
    $$('[data-vm-console]').forEach((button) => button.classList.toggle("hidden", !hasDomain));
    $$('[data-vm-power="reboot"],[data-vm-power="reset"],[data-vm-power="hard-stop"]').forEach(button => {
      button.classList.toggle("hidden", !hasDomain || !isRunning && !(isPaused && button.dataset.vmPower === "hard-stop"));
    });
    const maintenance = vm.metadata?.maintenance || {};
    const maintenanceEnabled = maintenance.enabled === true;
    $("#vm-maintenance-banner")?.classList.toggle("hidden", !maintenanceEnabled);
    setText("#vm-maintenance-reason", maintenance.reason || "Customer mutations are temporarily unavailable.");
    $$('[data-vm-maintenance-enable]').forEach((button) => button.classList.toggle("hidden", maintenanceEnabled));
    $$('[data-vm-maintenance-disable]').forEach((button) => button.classList.toggle("hidden", !maintenanceEnabled));
    const diskProtection = vm.metadata?.disk_protection || {};
    fillForm($("#vm-disk-protection-form"), { deletion_lock: diskProtection.deletion_lock === true, snapshot_before_reinstall: diskProtection.snapshot_before_reinstall === true });
    const guestTools = vm.guest_tools || {};
    const guestToolsLabel = !guestTools.enabled
      ? "Not installed"
      : guestTools.connected
        ? `Connected${guestTools.installed_version ? ` · ${guestTools.installed_version}` : ""}`
        : guestTools.status === "pending"
          ? "Installation pending first boot"
          : `Unavailable${guestTools.last_error ? ` · ${guestTools.last_error}` : ""}`;
    setText("#vm-guest-tools-status", guestToolsLabel);
    $("[data-probe-guest-tools]")?.toggleAttribute("disabled", !guestTools.enabled);

    renderVmReadings(vm.metrics);
    $("#vm-metric-traffic-bar").parentElement.hidden = !detail.trafficLimit;
    setText("#vm-metric-traffic", detail.trafficBlocked ? "Blocked" : (detail.trafficLimit ? percent(detail.trafficPct, 1) : "Unlimited")); setProgress("#vm-metric-traffic-bar", detail.trafficPct || 0); setText("#vm-metric-traffic-detail", detail.trafficBlocked ? `${bytes(detail.trafficUsed)} used · network disabled` : (detail.trafficLimit ? `${bytes(detail.trafficUsed)} of ${bytes(detail.trafficLimit)}` : `${bytes(detail.trafficUsed)} used`));
    const configFacts = [
      ["Operating system", `${detail.osName}${detail.osVersion ? ` ${detail.osVersion}` : ""}`], ["vCPU", detail.cpu], ["Memory", bytes(detail.ramTotal)], ["Disk", bytes(detail.diskTotal, 0)],
      ["Guest-agent profile", detail.guestAgent ? "Declared by image" : "Not declared"], ["Autostart", vm.autostart ? "Enabled" : "Disabled"], ["Port speed", detail.portMbps ? `${detail.portMbps} Mbit/s` : "Uncapped"], ["Owner", detail.owner],
    ];
    window.VexaDetails.renderFacts($("#vm-config-facts"), configFacts);
    fillForm($("#vm-resource-form"), { hostname: detail.hostname, cpu: detail.cpu, ram_mb: Math.round(detail.ramTotal / MiB), disk_gb: Math.round(detail.diskTotal / GiB), port_limit_mbps: detail.portMbps || "", traffic_quota_gb: quotaGiB(detail.trafficLimit) });
    const revealButton = $("[data-reveal-vm-secret]");
    revealButton?.toggleAttribute("disabled", !vm.password_present);
    if (!vm.password_present) setText("#vm-secret-display", "No stored password");
    fillForm($("#vm-dns-form"), { dns_servers: detail.dns });
    const disks = asArray(vm.disks);
    const diskList = $("#vm-disk-list");
    if (diskList) diskList.innerHTML = disks.length ? disks.map((disk) => `<div class="flex items-center justify-between gap-4 py-3"><div><p class="text-sm font-normal text-slate-300">${escapeHtml(disk.name || disk.target || "Primary disk")}</p><p class="mt-1 text-xs text-slate-600">${escapeHtml(disk.format || "qcow2")} · ${escapeHtml(disk.bus || "virtio")}</p></div><div class="text-right"><p class="text-sm text-slate-300">${bytes(disk.size_bytes || detail.diskTotal, 0)}</p><p class="mt-1 text-xs text-slate-600">${bytes(disk.physical_bytes || 0)} physical</p></div></div>`).join("") : `<div class="flex items-center justify-between py-3"><div><p class="text-sm font-normal text-slate-300">Primary disk</p><p class="mt-1 text-xs text-slate-600">Managed guest volume</p></div><p class="text-sm text-slate-300">${bytes(detail.diskTotal, 0)}</p></div>`;
    const interfaces = asArray(vm.interfaces || vm.network?.interfaces);
    const interfaceList = $("#vm-interface-list");
    if (interfaceList) interfaceList.innerHTML = `<table class="data-table min-w-[680px]"><thead><tr><th>Device</th><th>MAC</th><th>Bridge</th><th>Addresses</th><th>Live rate</th></tr></thead><tbody>${(interfaces.length ? interfaces : [{ name: vm.tap_name || vm.tap || "Primary", mac: vm.mac || vm.mac_address, bridge: vm.bridge || vm.bridge_name, addresses }]).map((item) => `<tr><td>${escapeHtml(item.name || item.target || "—")}</td><td class="font-mono text-xs">${escapeHtml(item.mac || item.mac_address || "—")}</td><td class="font-mono text-xs">${escapeHtml(item.bridge || "—")}</td><td class="font-mono text-xs">${escapeHtml(asArray(item.addresses || addresses).join(", ") || "—")}</td><td>${vm.metrics || item.rx_bps != null ? "↓ " + byteRate(item.rx_bps ?? detail.rxBps) + " · ↑ " + byteRate(item.tx_bps ?? detail.txBps) : "—"}</td></tr>`).join("")}</tbody></table>`;
    renderVmLinks(vm);
  }

  function renderVmLinks(vm) {
    const links = asArray(vm.status_tokens || vm.status_links);
    const target = $("#vm-status-links");
    if (!target) return;
    target.innerHTML = links.length ? links.map((link) => {
      const fresh = state.freshStatusLink && String(state.freshStatusLink.tokenId) === String(link.id);
      const reveal = fresh ? `<div class="mt-3 rounded-lg border border-emerald-300/20 bg-emerald-300/[.06] p-3"><p class="text-[11px] font-normal uppercase tracking-wider text-emerald-200">New link · shown only in this browser until refresh</p><code class="mt-2 block break-all font-mono text-xs text-emerald-100">${escapeHtml(state.freshStatusLink.url)}</code><button type="button" class="mt-3 text-xs font-normal text-emerald-200 hover:text-emerald-100" data-copy-status-link>Copy link</button></div>` : `<p class="mt-1 text-xs text-slate-600">The URL is shown only when created. Generate a replacement if it was not saved.</p>`;
      return `<div class="flex items-start justify-between gap-4 py-3"><div class="min-w-0"><p class="truncate text-sm font-normal text-slate-300">${escapeHtml(link.name || "Customer status")}</p><p class="mt-1 text-xs text-slate-600">${link.expires_at ? `Expires ${dateTime(link.expires_at)}` : "No fixed expiry"} · ${escapeHtml(asArray(link.scopes).join(", ") || "default scopes")}</p>${reveal}</div><button type="button" class="shrink-0 text-xs font-normal text-rose-300 hover:text-rose-200" data-revoke-status-link="${escapeHtml(link.id)}">Revoke</button></div>`;
    }).join("") : '<p class="py-4 text-sm text-slate-500">No active customer links.</p>';
  }

  function renderVmNetworkSecurity(payload = {}) {
    const profile = payload.profile || payload.data?.profile || {};
    const rules = asArray(payload.rules || payload.data?.rules);
    fillForm($("#vm-network-security-form"), {
      firewall_enabled: profile.firewall_enabled === true,
      ddos_enabled: profile.ddos_enabled === true,
      default_ingress_action: profile.default_ingress_action || "accept",
      default_egress_action: profile.default_egress_action || "accept",
      port_scan_protection: profile.port_scan_protection === true,
      drop_invalid_packets: profile.drop_invalid_packets === true,
      syn_rate_limit_pps: profile.syn_rate_limit_pps || "",
      udp_rate_limit_pps: profile.udp_rate_limit_pps || "",
      icmp_rate_limit_pps: profile.icmp_rate_limit_pps || "",
      new_connection_limit_pps: profile.new_connection_limit_pps || "",
    });
    const applied = profile.applied_revision != null && Number(profile.applied_revision) === Number(profile.revision) && !profile.last_error;
    setText("#vm-network-security-state", profile.last_error ? `Not applied: ${profile.last_error}` : applied ? `Revision ${profile.revision} is applied` : "Protection is disabled and consumes no packet-filtering resources");
    const target = $("#vm-firewall-rules");
    if (!target) return;
    target.innerHTML = rules.length ? rules.map((rule) => {
      const ports = asArray(rule.destination_ports).map((range) => Number(range.start) === Number(range.end) ? range.start : `${range.start}-${range.end}`).join(", ") || "All ports";
      return `<div class="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between"><div class="min-w-0"><div class="flex flex-wrap items-center gap-2"><span class="badge ${rule.enabled ? "border-emerald-300/20 text-emerald-200" : "border-slate-300/20 text-slate-400"}">${rule.enabled ? "Enabled" : "Off"}</span><span class="text-sm font-normal text-slate-200">${escapeHtml(rule.direction)} · ${escapeHtml(rule.action)} ${escapeHtml(rule.protocol)} ${escapeHtml(ports)}</span></div><p class="mt-1 truncate text-xs text-slate-500">${escapeHtml(rule.source_cidr || "Any source")} · ${escapeHtml(rule.description || "No description")}</p></div><div class="flex shrink-0 gap-2"><button type="button" class="btn-secondary px-3 py-2" data-firewall-toggle="${escapeHtml(rule.id)}" data-enabled="${rule.enabled ? "true" : "false"}">${rule.enabled ? "Disable" : "Enable"}</button><button type="button" class="btn-danger px-3 py-2" data-firewall-delete="${escapeHtml(rule.id)}">Delete</button></div></div>`;
    }).join("") : '<p class="py-3 text-sm text-slate-500">No rules configured.</p>';
  }

  function parsePortRanges(value) {
    const text = String(value || "").trim();
    if (!text) return [];
    return text.split(",").map((part) => {
      const match = part.trim().match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
      if (!match) throw new ApiError("Ports must be numbers or ranges such as 22 or 8000-8100.");
      const start = Number(match[1]); const end = Number(match[2] || match[1]);
      if (start < 1 || end > 65535 || start > end) throw new ApiError("Port ranges must be between 1 and 65535.");
      return { start, end };
    });
  }

  function renderVmSnapshots(items = []) {
    const target = $("#vm-snapshot-list");
    if (!target) return;
    if (!items.length) {
      target.innerHTML = '<p class="py-4 text-sm text-slate-500">No snapshots have been created.</p>';
      return;
    }
    const rows = items.map(snapshot => {
      const id = escapeHtml(snapshot.id);
      const name = escapeHtml(snapshot.name);
      const disabled = snapshot.state === "ready" ? "" : "disabled";
      const state = snapshot.state === "ready" ? "Ready" : snapshot.state;
      return `<tr>
        <td class="font-medium">${name}</td><td>${escapeHtml(snapshot.description || "—")}</td>
        <td>${escapeHtml(dateTime(snapshot.created_at))}</td><td><span class="badge">${escapeHtml(state)}</span></td>
        <td><div class="flex gap-2">
          <button type="button" class="btn-secondary" data-snapshot-revert="${id}" data-snapshot-name="${name}" ${disabled}>Restore</button>
          <button type="button" class="btn-danger" data-snapshot-delete="${id}" data-snapshot-name="${name}" ${disabled}>Delete</button>
        </div></td></tr>`;
    }).join("");
    target.innerHTML = '<table class="data-table" aria-label="Snapshots"><thead><tr><th>Name</th><th>Description</th><th>Created</th><th>State</th><th>Actions</th></tr></thead><tbody>' + rows + '</tbody></table>';
  }

  async function refreshVmAudit() {
    const list = $("#vm-audit-list");
    const button = $("[data-refresh-vm-audit]");
    button.disabled = true;
    try {
      const response = await api("/api/v1/audit?resource_id=" + encodeURIComponent(currentVmId()) + "&limit=50", { timeoutMs: 15000 });
      const items = listPayload(response).items;
      list.innerHTML = items.map(item => `<li class="flex flex-wrap items-start justify-between gap-2 py-3">
        <div><p class="font-medium">${escapeHtml(item.action)} · ${item.success ? "Succeeded" : "Failed"}</p>
          <p class="mt-1 text-xs text-slate-500">${escapeHtml([item.actor_type, item.actor_id, item.source_ip].filter(Boolean).join(" · ") || "System")}</p>
        </div><time class="text-xs text-slate-500">${escapeHtml(dateTime(item.occurred_at))}</time></li>`).join("") ||
        '<li class="py-4 text-sm text-slate-500">No audit events recorded.</li>';
    } catch (error) {
      list.textContent = "Audit unavailable. " + error.message;
    } finally { button.disabled = false; }
  }

  async function loadVmDetail() {
    const id = currentVmId();
    if (!id) return;
    try {
      const [vmResult, ipsResult, securityResult, snapshotsResult] = await Promise.allSettled([
        api("/api/v1/vms/" + encodeURIComponent(id), { timeoutMs: 15000 }),
        apiFirst(["/api/v1/network/addresses?status=free&limit=1000", "/api/v1/ip-addresses?status=free&limit=1000"], { timeoutMs: 15000 }),
        api("/api/v1/vms/" + encodeURIComponent(id) + "/network-security", { timeoutMs: 15000 }),
        api("/api/v1/vms/" + encodeURIComponent(id) + "/snapshots", { timeoutMs: 15000 }),
      ]);
      if (vmResult.status === "rejected") throw vmResult.reason;
      const vm = vmResult.value?.data || vmResult.value?.vm || vmResult.value;
      state.ips = ipsResult.status === "fulfilled" ? listPayload(ipsResult.value).items.filter((item) => item.assignable !== false && item.blacklisted !== true) : [];
      renderVmDetail(vm);
      state.vmMonitor.update();
      refreshVmAudit();
      const security = securityResult.value?.data || securityResult.value;
      window.VexaDetails.renderFeatures(state.currentVm, security?.profile);
      $("#vm-network-security-form").inert = !security;
      $("#vm-firewall-rule-form").inert = !security;
      if (security) renderVmNetworkSecurity(security);
      else {
        setText("#vm-firewall-rules", "Rules unavailable");
        setText("#vm-network-security-state", "Protection status unavailable. " + securityResult.reason?.message);
      }
      if (snapshotsResult.status === "fulfilled") renderVmSnapshots(listPayload(snapshotsResult.value).items);
      else setText("#vm-snapshot-list", "Snapshots unavailable. " + snapshotsResult.reason.message);
      const ipFailed = ipsResult.status === "rejected";
      $("#vm-network-form button").disabled = ipFailed;
      setText("#vm-address-error", ipFailed ? "Address inventory unavailable. " + ipsResult.reason.message : "");
      const assigned = new Set([...state.currentVm.publicV4, ...state.currentVm.publicV6, ...state.currentVm.privateV4, ...state.currentVm.privateV6]);
      const select = $("#vm-ip-addresses");
      if (select) select.innerHTML = [...state.ips, ...[...assigned].map((address) => ({ id: address, address }))].filter((item, index, array) => array.findIndex((other) => String(other.address) === String(item.address)) === index).map((item) => `<option value="${escapeHtml(item.address)}" ${assigned.has(item.address) ? "selected" : ""}>${escapeHtml(item.address)} · ${escapeHtml(item.status || (assigned.has(item.address) ? "assigned" : "free"))}</option>`).join("");
      $("#vm-power-actions").inert = false;
      $("#vm-panels").inert = false;
      $("#vm-detail-error")?.classList.add("hidden");
      setLiveState("live", "Live");
    } catch (error) {
      $("#vm-power-actions").inert = true;
      $("#vm-panels").inert = true;
      setText("#vm-title", "Guest unavailable");
      setText("#vm-summary", "");
      const box = $("#vm-detail-error");
      if (box) { box.textContent = `${error.message}${error.requestId ? ` · Request ${error.requestId}` : ""}`; box.classList.remove("hidden"); }
      setLiveState("error", "Unavailable");
    }
  }

  async function vmDetailPower(action) {
    const vm = state.currentVm; if (!vm) return;
    if (["shutdown", "hard-stop", "reset", "suspend", "reboot"].includes(action)) {
      const label = action === "reboot" ? "Reboot" : action === "shutdown" ? "Shut down" : action === "hard-stop" ? "Force stop" : action === "reset" ? "Hard reboot" : "Pause";
      const message = action === "reboot" ? "The guest receives a reboot request. Active sessions may disconnect." : action === "shutdown" ? "The guest receives a graceful shutdown request." : action === "suspend" ? "CPU execution will stop while memory remains allocated." : "Unsaved guest data may be lost.";
      const approved = await confirmAction({ title: `${label} ${vm.name}?`, message, confirmLabel: "Continue", danger: ["hard-stop", "reset"].includes(action) });
      if (!approved) return;
    }
    try { const response = await api(`/api/v1/vms/${encodeURIComponent(vm.id)}/actions/${action}`, { method: "POST", body: {} }); toast(`${action} requested`, "success"); await followOperation(response?.data || response); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); }
  }

  function openVmAction(mode) {
    const dialog = $("#vm-action-dialog"); const form = $("#vm-action-form"); const fields = $("#vm-action-fields");
    if (!dialog || !form || !fields || !state.currentVm) return;
    form.dataset.action = mode;
    const vm = state.currentVm;
    if (mode === "password") {
      setText("#vm-action-title", "Set a new guest password");
      fields.innerHTML = `<label><span class="label">New password</span><div class="flex gap-2"><input id="vm-new-password" name="password" type="password" minlength="12" class="field" autocomplete="new-password" required><button type="button" class="btn-secondary" data-modal-generate>Generate</button></div></label>`;
    } else if (mode === "status-link") {
      setText("#vm-action-title", "Create customer status link");
      fields.innerHTML = `<div class="space-y-4"><label><span class="label">Expires</span><input name="expires_at" type="datetime-local" class="field"><span class="mt-1.5 block text-xs text-slate-600">Defaults to seven days; each browser session lasts ten minutes.</span></label><fieldset><legend class="label">Allowed actions</legend><div class="grid gap-2 sm:grid-cols-2"><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="vm:power" checked>Power controls</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="vm:reinstall" checked>Reinstall OS</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="vm:dns" checked>Edit stored DNS</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="vm:password:read">Reveal password</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="vm:password:write">Change password record</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="ssh:write">Manage SSH keys</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="recovery:write">Offline disk password recovery</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="firewall:write">Manage VM firewall</label><label class="flex gap-2 rounded-xl border border-white/[.07] p-3 text-sm"><input type="checkbox" name="scopes" value="vm:vnc" checked>Open console</label></div></fieldset></div>`;
    } else if (mode === "reinstall") {
      setText("#vm-action-title", `Reinstall ${vm.name}`);
      fields.innerHTML = `<div class="rounded-xl border border-rose-300/20 bg-rose-300/[.07] p-4 text-sm text-rose-100">The system disk and all data on it will be permanently replaced.</div><label class="mt-4 block"><span class="label">Installation image</span><select name="image_id" class="field" required><option value="">Select an image…</option>${state.images.filter(isReadyImage).map((image) => `<option value="${escapeHtml(image.id || image.slug)}" data-install-mode="${escapeHtml(imageMode(image))}" data-os-family="${escapeHtml(image.os_family || "")}">${escapeHtml(imageLabel(image))} · ${escapeHtml(imageMode(image))}</option>`).join("")}</select></label><label class="mt-4 block" data-reinstall-password><span class="label">New administrator password <span class="normal-case tracking-normal text-slate-600">(optional when one is already stored)</span></span><input name="password" type="password" minlength="12" class="field" autocomplete="new-password"></label><div class="mt-4 hidden rounded-xl border border-amber-300/20 bg-amber-300/[.07] p-4 text-sm leading-6 text-amber-100" data-manual-password-notice>Manual installers set credentials interactively through VNC. The old stored password is removed only after the reinstall succeeds.</div><label class="mt-4 flex items-start gap-3 rounded-xl border border-white/[.07] p-4"><input name="install_guest_tools" type="checkbox" ${vm.guest_tools?.enabled ? "checked" : ""}><span><span class="block text-sm text-slate-200">${vm.guest_tools?.enabled ? "Keep Vexa Guest Tools installed" : "Install Vexa Guest Tools"}</span><span data-reinstall-tools-status class="mt-1 block text-xs text-slate-500">Choose an image to verify compatibility.</span></span></label><label class="mt-4 block"><span class="label">Type ${escapeHtml(vm.name)} to continue</span><input name="confirmation" class="field" required autocomplete="off"></label>`;
      const select = $('select[name="image_id"]', fields);
      select?.addEventListener("change", () => { updateReinstallPasswordMode(select, fields, !vm.password_present); updateReinstallGuestToolsMode(select, fields, vm); });
      updateReinstallPasswordMode(select, fields, !vm.password_present);
      updateReinstallGuestToolsMode(select, fields, vm);
    } else if (mode === "maintenance") {
      setText("#vm-action-title", `Enter maintenance for ${vm.name}`);
      fields.innerHTML = `<div class="rounded-xl border border-amber-300/20 bg-amber-300/[.07] p-4 text-sm leading-6 text-amber-100">Customer-token changes will be blocked. Administrators can still manage the guest and the status page remains readable.</div><label class="mt-4 block"><span class="label">Reason shown to administrators</span><textarea name="reason" class="field min-h-24 resize-y" maxlength="500" placeholder="Scheduled operating-system maintenance"></textarea></label>`;
    }
    $("[data-modal-generate]", fields)?.addEventListener("click", () => { const input = $("#vm-new-password"); input.value = randomPassword(); input.type = "text"; });
    $("#vm-action-error")?.classList.add("hidden");
    dialog.showModal();
  }

  async function initVmDetail() {
    const id = currentVmId();
    window.VexaMedia?.init({ id, api, confirmAction, toast, loadVmDetail });
    window.VexaDetails.bindNavigation(id);
    state.vmMonitor = window.VexaDetails.monitor({ id, api, renderChart, renderReadings: renderVmReadings, byteRate, dateTime });
    $("[data-refresh-vm-audit]").addEventListener("click", refreshVmAudit);
    $$('[data-vm-power]').forEach((button) => button.addEventListener("click", () => vmDetailPower(button.dataset.vmPower)));
    $("[data-close-vm-action]")?.addEventListener("click", () => $("#vm-action-dialog")?.close());
    $("#vm-resource-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const values = formObject(event.currentTarget);
      const hostname = String(values.hostname || "").trim();
      const hostnameChanged = hostname !== String(state.currentVm?.hostname || "");
      try {
        const body = window.VexaDetails.resourcePatch(state.currentVm, {
          vcpus: finite(values.cpu),
          memory_mib: finite(values.ram_mb),
          disk_gib: finite(values.disk_gb),
          network_limit_mbps: values.port_limit_mbps ? finite(values.port_limit_mbps) : null,
          ...quotaUpdate(values.traffic_quota_gb, state.currentVm.trafficLimit),
          ...(hostnameChanged ? { hostname } : {}),
        });
        if (!await window.VexaDetails.reviewResources(state.currentVm, body, confirmAction)) return;
        const response = await api(`/api/v1/vms/${encodeURIComponent(id)}`, { method: "PATCH", headers: { "Idempotency-Key": randomUuid() }, body });
        await followOperation(response?.data || response);
        toast(hostnameChanged ? guestApplyMessage(response, "Configuration updated") : "Resources updated", hostnameChanged ? guestApplyKind(response) : "success");
        await loadVmDetail();
      } catch (error) { toast(error.message, "error", error.requestId); }
    });
    $("#vm-disk-protection-form").addEventListener("submit", async event => {
      event.preventDefault();
      const values = formObject(event.currentTarget);
      const body = { deletion_lock: Boolean(values.deletion_lock), snapshot_before_reinstall: Boolean(values.snapshot_before_reinstall) };
      const previous = state.currentVm.metadata?.disk_protection || {};
      const reducing = previous.deletion_lock && !body.deletion_lock || previous.snapshot_before_reinstall && !body.snapshot_before_reinstall;
      const approved = await confirmAction({
        title: "Update disk protection for " + state.currentVm.name + "?",
        message: "Deletion lock   " + (body.deletion_lock ? "Enabled" : "Disabled") + "\nSnapshot before reinstall   " + (body.snapshot_before_reinstall ? "Enabled" : "Disabled"),
        confirmLabel: "Update protection", danger: Boolean(reducing),
      });
      if (!approved) return;
      try {
        await api("/api/v1/vms/" + encodeURIComponent(id) + "/disk-protection", { method: "PUT", body });
        toast("Disk protection updated", "success");
        await loadVmDetail();
      } catch (error) { toast(error.message, "error", error.requestId); }
    });
    $("#vm-snapshot-form").addEventListener("submit", async event => {
      event.preventDefault();
      const form = event.currentTarget;
      const values = formObject(form);
      const button = form.querySelector("button");
      button.disabled = true;
      try {
        const response = await api("/api/v1/vms/" + encodeURIComponent(id) + "/snapshots", {
          method: "POST", headers: { "Idempotency-Key": randomUuid() },
          body: { name: values.name.trim(), description: values.description.trim() || null },
        });
        form.reset();
        toast("Snapshot requested", "info");
        await followOperation(response?.data || response);
        toast("Snapshot created", "success");
      } catch (error) { toast(error.message, "error", error.requestId); }
      finally {
        button.disabled = false;
        await loadVmDetail();
      }
    });
    $("[data-reset-vm-traffic]")?.addEventListener("click", async () => { const approved = await confirmAction({ title: "Reset traffic usage?", message: "Usage will return to zero and a Vexa-VM quota block will be removed. This starts a new accounting period.", confirmLabel: "Reset traffic" }); if (!approved) return; try { await api(`/api/v1/vms/${encodeURIComponent(id)}/traffic/reset`, { method: "POST", body: {} }); toast("Traffic usage reset", "success"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("#vm-network-form").addEventListener("submit", async event => {
      event.preventDefault();
      const form = event.currentTarget;
      const desired = asArray(formObject(form).ip_addresses);
      const vm = state.currentVm;
      const current = [...vm.publicV4, ...vm.publicV6, ...vm.privateV4, ...vm.privateV6];
      const add = desired.filter(address => !current.includes(address));
      const remove = current.filter(address => !desired.includes(address));
      if (!add.length && !remove.length) return toast("Network assignment is already current", "info");
      const approved = await confirmAction({
        title: "Change addresses for " + vm.name + "?",
        message: "Assign   " + (add.join(", ") || "None") + "\nRelease   " + (remove.join(", ") || "None") +
          "\n\nAddresses are applied one at a time. Removing an address can disconnect the guest.",
        confirmLabel: "Apply addresses", danger: Boolean(remove.length),
      });
      if (!approved) return;
      const button = form.querySelector("button");
      button.disabled = true;
      try {
        // Never release the current address if the replacement could not be assigned.
        let result;
        for (const address of [...add, ...remove]) {
          const body = add.includes(address) ? { vm_id: id, primary: desired.indexOf(address) === 0 } : { status: "free" };
          const response = await api("/api/v1/network/addresses/" + encodeURIComponent(address), { method: "PATCH", body });
          result = response?.guest_tools;
          if (result?.status === "rejected") throw new ApiError(result.message || "Guest Tools rejected the change.");
        }
        toast(result?.message || "Network assignment updated", result?.pending ? "info" : "success");
      } catch (error) {
        toast("Address changes stopped. Check the updated assignments. " + error.message, "error", error.requestId);
      } finally { await loadVmDetail(); }
    });
    $("#vm-dns-form").addEventListener("submit", async event => {
      event.preventDefault();
      const body = { dns_servers: splitLines(formObject(event.currentTarget).dns_servers) };
      if (!await confirmAction({ title: "Update DNS for " + state.currentVm.name + "?", message: body.dns_servers.join("\n"), danger: false, confirmLabel: "Save and apply" })) return;
      try {
        const response = await api("/api/v1/vms/" + encodeURIComponent(id) + "/dns", { method: "PUT", body });
        toast(guestApplyMessage(response, "DNS configuration saved"), guestApplyKind(response));
        await loadVmDetail();
      } catch (error) { toast(error.message, "error", error.requestId); }
    });
    $("#vm-network-security-form").addEventListener("submit", async event => {
      event.preventDefault();
      const values = formObject(event.currentTarget);
      const optionalNumber = value => String(value || "").trim() ? finite(value) : null;
      const body = {
        firewall_enabled: Boolean(values.firewall_enabled),
        ddos_enabled: Boolean(values.ddos_enabled),
        default_ingress_action: values.default_ingress_action,
        default_egress_action: values.default_egress_action,
        port_scan_protection: Boolean(values.port_scan_protection),
        drop_invalid_packets: Boolean(values.drop_invalid_packets),
        syn_rate_limit_pps: optionalNumber(values.syn_rate_limit_pps),
        udp_rate_limit_pps: optionalNumber(values.udp_rate_limit_pps),
        icmp_rate_limit_pps: optionalNumber(values.icmp_rate_limit_pps),
        new_connection_limit_pps: optionalNumber(values.new_connection_limit_pps),
      };
      const summary = [
        "Firewall   " + (body.firewall_enabled ? "Enabled" : "Disabled"),
        "Default inbound   " + body.default_ingress_action,
        "Default outbound   " + body.default_egress_action,
        "Flood protection   " + (body.ddos_enabled ? "Enabled" : "Disabled"),
        "Scan protection   " + (body.port_scan_protection && body.ddos_enabled ? "Enabled" : "Disabled"),
        "Drop invalid packets   " + (body.drop_invalid_packets ? "Yes" : "No"),
        "Verify access rules before applying. A restrictive policy may disconnect the guest.",
      ];
      if (!await confirmAction({ title: "Change firewall for " + state.currentVm.name + "?", message: summary.join("\n"), confirmLabel: "Apply policy" })) return;
      try {
        await api("/api/v1/vms/" + encodeURIComponent(id) + "/network-security", { method: "PATCH", body });
        toast("Network protection policy saved", "success");
        await loadVmDetail();
      } catch (error) { toast(error.message, "error", error.requestId); }
    });
    $("#vm-firewall-rule-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; const values = formObject(form); try { const destinationPorts = parsePortRanges(values.destination_ports); if (destinationPorts.length && !["tcp", "udp"].includes(values.protocol)) throw new ApiError("Ports can only be used with TCP or UDP rules."); await api(`/api/v1/vms/${encodeURIComponent(id)}/firewall/rules`, { method: "POST", body: { priority: 1000, direction: values.direction, action: values.action, protocol: values.protocol, source_cidr: String(values.source_cidr || "").trim() || null, destination_cidr: null, source_ports: [], destination_ports: destinationPorts, log: false, enabled: Boolean(values.enabled), description: String(values.description || "").trim() } }); form.reset(); toast("Firewall rule created", "success"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("[data-reveal-vm-secret]")?.addEventListener("click", async () => { try { const response = await api(`/api/v1/vms/${encodeURIComponent(id)}/password`); const secret = response?.data?.password || response?.password; if (!secret) throw new ApiError("No stored password is available."); revealSecret($("#vm-secret-display"), $("#vm-secret-timer"), secret); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("[data-reset-vm-password]")?.addEventListener("click", () => openVmAction("password"));
    $("[data-probe-guest-tools]")?.addEventListener("click", async () => { try { const response = await api(`/api/v1/vms/${encodeURIComponent(id)}/guest-tools/probe`, { method: "POST", body: {} }); const result = response?.data?.result || response?.result; toast(result?.message || "Guest Tools connection checked", result?.status === "healthy" ? "success" : "error"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("[data-create-status-link]")?.addEventListener("click", () => openVmAction("status-link"));
    $("[data-vm-reinstall]")?.addEventListener("click", async () => { if (!state.images.length) { try { state.images = listPayload(await apiFirst(["/api/v1/isos", "/api/v1/images"])).items.map(normalizeImage); } catch {} } openVmAction("reinstall"); });
    $$('[data-vm-maintenance-enable]').forEach((button) => button.addEventListener("click", () => openVmAction("maintenance")));
    $$('[data-vm-maintenance-disable]').forEach((button) => button.addEventListener("click", async () => { const approved = await confirmAction({ title: `End maintenance for ${state.currentVm?.name || id}?`, message: "Customer-token actions will be available again according to the link scopes.", confirmLabel: "End maintenance" }); if (!approved) return; try { await api(`/api/v1/vms/${encodeURIComponent(id)}/maintenance`, { method: "PUT", body: { enabled: false, reason: "" } }); toast("Maintenance ended", "success"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } }));
    $$('[data-vm-console]').forEach((button) => button.addEventListener("click", async () => { try { const response = await api(`/api/v1/vms/${encodeURIComponent(id)}/vnc-tokens`, { method: "POST", body: {} }); const url = response?.data?.url || response?.url; if (!url) throw new ApiError("Console link was not returned."); window.open(url, "_blank", "noopener,noreferrer"); } catch (error) { toast(error.message, "error", error.requestId); } }));
    $("[data-vm-delete]")?.addEventListener("click", async (event) => { const button = event.currentTarget; const name = state.currentVm?.name || id; const approved = await confirmAction({ title: `Delete ${name}?`, message: "The domain and its managed disks will be permanently removed.", phrase: name, confirmLabel: "Delete virtual machine" }); if (!approved) return; button.disabled = true; try { const response = await api(`/api/v1/vms/${encodeURIComponent(id)}`, { method: "DELETE", headers: { "Idempotency-Key": randomUuid() } }); await followOperation(response?.data || response); toast("Virtual machine deleted", "success"); location.assign("/vms"); } catch (error) { button.disabled = false; toast(error.message, "error", error.requestId); } });
    $("#vm-action-form")?.addEventListener("submit", async (event) => {
      event.preventDefault(); const form = event.currentTarget; const values = formObject(form); const action = form.dataset.action; const errorBox = $("#vm-action-error"); errorBox?.classList.add("hidden");
      try {
        let response;
        if (action === "password") response = await api(`/api/v1/vms/${encodeURIComponent(id)}/password`, { method: "PUT", body: { password: values.password } });
        else if (action === "status-link") { const requestedScopes = asArray(values.scopes); if (requestedScopes.includes("firewall:write")) requestedScopes.push("firewall:read"); response = await api(`/api/v1/vms/${encodeURIComponent(id)}/status-tokens`, { method: "POST", body: { scopes: [...new Set(["vm:read", ...requestedScopes])], expires_at: unixSeconds(values.expires_at), bound_ip: null } }); }
        else if (action === "reinstall") { if (values.confirmation !== state.currentVm.name) throw new ApiError("The VM name does not match."); const password = String(values.password || "").trim(); response = await api(`/api/v1/vms/${encodeURIComponent(id)}/reinstall`, { method: "POST", headers: { "Idempotency-Key": randomUuid() }, body: { image_id: values.image_id, install_guest_tools: Boolean(values.install_guest_tools), ...(password ? { password } : {}) } }); }
        else if (action === "maintenance") response = await api(`/api/v1/vms/${encodeURIComponent(id)}/maintenance`, { method: "PUT", body: { enabled: true, reason: String(values.reason || "").trim() } });
        form.reset(); $("#vm-action-dialog")?.close();
        if (action === "status-link") {
          const url = response?.data?.url || response?.url;
          const record = response?.data?.record || response?.record;
          if (!url || !record?.id) throw new ApiError("The status link was created but its one-time URL was not returned.");
          state.freshStatusLink = { tokenId: record.id, url };
          const knownLinks = asArray(state.currentVm?.status_tokens || state.currentVm?.status_links)
            .filter((link) => String(link.id) !== String(record.id));
          state.currentVm = { ...(state.currentVm || {}), status_tokens: [record, ...knownLinks] };
          renderVmLinks(state.currentVm);
          $(`[data-vm-tab='access']`)?.click();
          toast("Customer status link created and displayed below", "success");
        }
        else toast(action === "password" ? guestApplyMessage(response, "Guest password updated") : action === "maintenance" ? "Maintenance enabled" : "Reinstall started", action === "password" ? guestApplyKind(response) : "success");
        if (response?.operation || response?.data?.operation) await followOperation(response?.data || response);
        await loadVmDetail();
      } catch (error) { if (errorBox) { errorBox.textContent = `${error.message}${error.requestId ? ` · ${error.requestId}` : ""}`; errorBox.classList.remove("hidden"); } }
    });
    document.addEventListener("click", async (event) => { const copy = event.target.closest("[data-copy-status-link]"); if (copy) { if (state.freshStatusLink?.url) await copyText(state.freshStatusLink.url, "Status link copied"); return; } const revoke = event.target.closest("[data-revoke-status-link]"); if (!revoke) return; const approved = await confirmAction({ title: "Revoke customer link?", message: "Anyone currently using this status link will lose access.", confirmLabel: "Revoke link" }); if (!approved) return; try { await api(`/api/v1/vms/${encodeURIComponent(id)}/status-tokens/${encodeURIComponent(revoke.dataset.revokeStatusLink)}`, { method: "DELETE" }); if (state.freshStatusLink && String(state.freshStatusLink.tokenId) === String(revoke.dataset.revokeStatusLink)) state.freshStatusLink = null; toast("Status link revoked", "success"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } });
    document.addEventListener("click", async (event) => { const toggle = event.target.closest("[data-firewall-toggle]"); const remove = event.target.closest("[data-firewall-delete]"); if (!toggle && !remove) return; const ruleId = toggle?.dataset.firewallToggle || remove?.dataset.firewallDelete; if (remove) { const approved = await confirmAction({ title: "Delete firewall rule?", message: "The rule will be removed from the next atomic policy revision.", confirmLabel: "Delete rule" }); if (!approved) return; } try { if (toggle) await api(`/api/v1/vms/${encodeURIComponent(id)}/firewall/rules/${encodeURIComponent(ruleId)}`, { method: "PATCH", body: { enabled: toggle.dataset.enabled !== "true" } }); else await api(`/api/v1/vms/${encodeURIComponent(id)}/firewall/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" }); toast(toggle ? "Firewall rule updated" : "Firewall rule deleted", "success"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } });
    document.addEventListener("click", async (event) => { const revert = event.target.closest("[data-snapshot-revert]"); const remove = event.target.closest("[data-snapshot-delete]"); if (!revert && !remove) return; const snapshotId = revert?.dataset.snapshotRevert || remove?.dataset.snapshotDelete; const approved = await confirmAction({ title: (revert ? "Restore " : "Delete ") + (revert || remove).dataset.snapshotName + "?", message: revert ? "The current disk state will be replaced by the selected snapshot." : "This recovery point will be permanently removed.", confirmLabel: revert ? "Restore snapshot" : "Delete snapshot", danger: true }); if (!approved) return; try { if (revert) await api(`/api/v1/vms/${encodeURIComponent(id)}/snapshots/${encodeURIComponent(snapshotId)}/revert`, { method: "POST", body: {} }); else await api(`/api/v1/vms/${encodeURIComponent(id)}/snapshots/${encodeURIComponent(snapshotId)}`, { method: "DELETE" }); toast(revert ? "Snapshot restored" : "Snapshot deleted", "success"); await loadVmDetail(); } catch (error) { toast(error.message, "error", error.requestId); } });
    await loadVmDetail();
  }

  function revealSecret(display, timer, value) {
    if (!display) return;
    window.clearInterval(state.secretTimer);
    let remaining = 30;
    display.textContent = value;
    display.classList.remove("tracking-[.2em]", "text-slate-500");
    display.classList.add("break-all", "tracking-normal", "text-orbit-300");
    timer?.classList.remove("hidden");
    const tick = () => {
      if (timer) timer.textContent = `Hides automatically in ${remaining} seconds`;
      if (remaining <= 0) {
        window.clearInterval(state.secretTimer);
        display.textContent = "••••••••••••";
        display.classList.add("tracking-[.2em]", "text-slate-500");
        display.classList.remove("break-all", "tracking-normal", "text-orbit-300");
        timer?.classList.add("hidden");
      }
      remaining -= 1;
    };
    tick(); state.secretTimer = window.setInterval(tick, 1000);
  }

  function normalizeIp(item = {}) {
    const address = item.address || item.ip || item.ip_address || "";
    const rawStatus = item.main || item.is_main ? "main" : item.status || (item.reserved ? "reserved" : item.assigned_to || item.vm_id ? "used" : "free");
    const status = String(rawStatus).toLowerCase().replaceAll("_", "-").replace("main-ip", "main");
    const rawFamily = item.family || (String(address).includes(":") ? "ipv6" : "ipv4");
    const familyToken = String(rawFamily).toLowerCase();
    const family = familyToken === "v6" || familyToken === "ipv6" || familyToken === "6" || String(address).includes(":") ? "ipv6" : "ipv4";
    const scope = String(item.scope || (item.public === false ? "private" : "public")).toLowerCase();
    return { ...item, recordId: item.id || address, id: address, address, family, status, pool: item.pool_name || item.pool || item.network_name || item.pool_id || "—", association: item.vm_name || item.assigned_to || item.assigned_vm_id || item.node_name || "", gateway: item.gateway || item.gateway_ip || "", scope };
  }

  function isPublicFreeIp(item) {
    return Boolean(item?.address) && item.scope === "public" && item.status === "free" && item.assignable !== false && item.blacklisted !== true;
  }

  function compareIpAddresses(left, right) {
    const familyOrder = Number(left.family === "ipv6") - Number(right.family === "ipv6");
    return familyOrder || String(left.address || "").localeCompare(String(right.address || ""), undefined, { numeric: true, sensitivity: "base" });
  }

  function preferredPublicIp() {
    return state.ips.find(isPublicFreeIp);
  }

  function normalizePool(item = {}) {
    const cidr = item.cidr || item.range || item.network || "";
    const familyToken = String(item.family || (String(cidr).includes(":") ? "ipv6" : "ipv4")).toLowerCase();
    const family = familyToken === "v6" || familyToken === "ipv6" || familyToken === "6" || String(cidr).includes(":") ? "ipv6" : "ipv4";
    return {
      ...item,
      id: item.id || item.uuid || cidr || item.name,
      name: item.name || item.label || cidr || "Unnamed pool",
      cidr,
      family,
      scope: String(item.scope || (item.public === false ? "private" : "public")).toLowerCase(),
      gateway: item.gateway || item.gateway_ip || "",
      bridge: item.bridge || item.bridge_name || "",
      mtu: finite(item.mtu),
      enabled: item.enabled !== false,
    };
  }

  function poolAddressCounts(pool) {
    const addresses = state.ips.filter((item) => {
      const poolId = item.pool_id || item.poolId;
      return poolId ? String(poolId) === String(pool.id) : item.pool === pool.name || item.pool === pool.cidr;
    });
    return {
      total: addresses.length,
      free: addresses.filter((item) => item.status === "free" && item.assignable !== false && item.blacklisted !== true).length,
      reserved: addresses.filter((item) => item.status === "reserved" || item.status === "main").length,
      used: addresses.filter((item) => item.status === "used").length,
    };
  }

  function renderNetworkPools() {
    const count = state.pools.length;
    $("#network-pool-grid").classList.toggle("hidden", !count);
    $("#network-pools-empty").classList.toggle("hidden", count > 0);
    setText("#network-pool-count", `${count} configured range${count === 1 ? "" : "s"}`);
    $("#pool-table-body").innerHTML = state.pools.map(pool => {
      const counts = poolAddressCounts(pool);
      return `<tr>
        <td>${escapeHtml(pool.name)} ${pool.enabled ? "" : '<span class="badge text-rose-300">Disabled</span>'}
          <small class="font-mono">${escapeHtml(pool.cidr)}</small></td>
        <td>${escapeHtml(pool.scope)}<small>${pool.family === "ipv6" ? "IPv6" : "IPv4"}</small></td>
        <td class="font-mono">${escapeHtml(pool.gateway || "—")}</td>
        <td>${escapeHtml(pool.bridge || "Node default")}</td><td>${escapeHtml(pool.vlan_id ?? "—")}</td>
        <td>${pool.mtu || "—"}</td><td>${counts.total}</td><td>${counts.free}</td>
        <td>${counts.used}</td><td>${counts.reserved}</td>
      </tr>`;
    }).join("");
  }

  const ipView = { page: 0, sort: "address", direction: 1, loading: false, writing: false, writable: false };

  // Expand abbreviated IPv6 groups before comparing. Lexical sorting would put
  // 2001:db8:1:: before 2001:db8::2, and IPv4 octets also need numeric order.
  function ipSortKey(address) {
    if (!address.includes(":")) return "4:" + address;
    const [start, end = ""] = address.split("::");
    const groups = s => s ? s.split(":").flatMap(part => {
      if (!part.includes(".")) return parseInt(part, 16);
      const [a,b,c,d] = part.split(".").map(Number);
      return [a * 256 + b, c * 256 + d];
    }) : [];
    const first = groups(start), last = groups(end);
    return "6:" + [...first, ...Array(Math.max(0, 8 - first.length - last.length)).fill(0), ...last].join(":");
  }

  function renderNetworkIps() {
    if (!ipView.loaded) return;
    const query = $("#ip-search").value.trim().toLowerCase();
    const status = $("#ip-status-filter").value;
    const family = $("#ip-family-filter").value;
    const filtered = state.ips.filter(ip =>
      (!query || [ip.address, ip.pool, ip.cidr, ip.association, ip.gateway, ip.status, ip.blacklisted ? "blacklisted" : ""].join(" ").toLowerCase().includes(query))
      && (!status || ip.status === status) && (!family || ip.family === family));
    const collator = new Intl.Collator(undefined, {numeric:true, sensitivity:"base"});
    const key = ip => ipView.sort === "address" ? ip.addressKey
      : ipView.sort === "gateway" ? ip.gatewayKey : ip[ipView.sort];
    filtered.sort((a,b) => ipView.direction * (collator.compare(key(a), key(b)) || collator.compare(a.addressKey, b.addressKey)));
    const size = Number($("#ip-page-size").value);
    ipView.page = Math.max(0, Math.min(ipView.page, Math.ceil(filtered.length / size) - 1));
    const start = ipView.page * size;
    const visible = filtered.slice(start, start + size);
    $("#ip-prev").disabled = !start;
    $("#ip-next").disabled = start + size >= filtered.length;
    setText("#ip-page-range", `${start + 1}–${start + visible.length} of ${filtered.length} addresses`);
    $("#ip-table-wrap").classList.toggle("hidden", !visible.length);
    $("#network-empty").classList.toggle("hidden", visible.length > 0 || !ipView.loaded);
    setText("#network-empty", state.ips.length ? "No addresses match these filters." :
      state.pools.length ? "These pools do not have any tracked addresses yet." : "Add an IP range to start tracking addresses.");
    $("#ip-table-body").innerHTML = visible.map(ip => {
      const id = escapeHtml(ip.address);
      const editable = ipView.writable && !ipView.writing && !ipView.loading && !ip.assigned_vm_id &&
        !ip.vm_id && !ip.assigned_to && ["free", "reserved"].includes(ip.status);
      const next = ip.status === "free" ? "reserved" : "free";
      const style = {free:"text-emerald-300", used:"text-orbit-300", reserved:"text-slate-500", main:"text-amber-200"};
      const association = ip.association || (ip.status === "free" ? ip.assignable === false || ip.blacklisted ? "Unavailable" : "Available" : "—");
      return `<tr>
        <td><input type="checkbox" data-select-ip="${id}" data-status="${escapeHtml(ip.status)}" ${editable ? "" : "disabled"} aria-label="Select ${id}"></td>
        <td><button type="button" class="font-mono" data-copy="${id}" title="Copy address">${id}</button>
          <small>${ip.family === "ipv6" ? "IPv6" : "IPv4"} · ${escapeHtml(ip.scope)}</small></td>
        <td>${escapeHtml(ip.pool)}<small class="font-mono">${escapeHtml(ip.cidr)}</small></td>
        <td><span class="badge ${style[ip.status] || ""}">${escapeHtml(ip.status === "main" ? "Main IP" : ip.status)}</span>
          ${ip.blacklisted ? '<span class="badge text-rose-300">Blocked</span>' : ""}</td>
        <td>${escapeHtml(association)}<small>${escapeHtml(ip.mac_address || ip.note)}</small></td>
        <td class="font-mono">${escapeHtml(ip.gateway || "—")}<small>${escapeHtml(ip.route)}</small></td>
        <td class="text-right">${editable ? `<button class="btn-secondary" data-ip-status="${next}" data-ip-id="${id}">${next === "reserved" ? "Reserve" : "Release"}</button>` : ip.status === "main" ? "Protected" : ""}</td>
      </tr>`;
    }).join("");
    updateIpBulk();
  }

  function updateIpBulk() {
    const available = $$("[data-select-ip]:enabled");
    const checked = available.filter(input => input.checked);
    const all = $("#select-all-ips");
    all.checked = checked.length > 0 && checked.length === available.length;
    all.indeterminate = checked.length > 0 && !all.checked;
    all.disabled = !available.length;
    $("#ip-bulk-toolbar").classList.toggle("hidden", !checked.length);
    setText("#ip-selected-count", checked.length);
    for (const button of $$("[data-ip-bulk]")) {
      const eligible = button.dataset.ipBulk === "reserve" ? "free" : "reserved";
      const count = checked.filter(input => input.dataset.status === eligible).length;
      button.disabled = !count;
      button.textContent = `${eligible === "free" ? "Reserve" : "Release"} (${count})`;
    }
  }

  function renderIpBlacklist(items = []) {
    state.ipBlacklist = items;
    const target = $("#ip-blacklist-list");
    if (!target) return;
    target.innerHTML = items.length ? items.map((entry) => `<div class="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between"><div class="min-w-0"><div class="flex flex-wrap items-center gap-2"><code class="font-mono text-sm text-orbit-300">${escapeHtml(entry.cidr)}</code><span class="badge ${entry.enabled ? "border-rose-300/20 text-rose-200" : "border-slate-300/20 text-slate-400"}">${entry.enabled ? "Active" : "Disabled"}</span></div><p class="mt-1 text-xs text-slate-500">${escapeHtml(entry.reason)}${entry.expires_at ? ` · expires ${escapeHtml(dateTime(entry.expires_at))}` : ""}</p></div><div class="flex shrink-0 gap-2"><button type="button" class="btn-secondary px-3 py-2" data-blacklist-toggle="${escapeHtml(entry.id)}" data-enabled="${entry.enabled ? "true" : "false"}">${entry.enabled ? "Disable" : "Enable"}</button><button type="button" class="btn-danger px-3 py-2" data-blacklist-delete="${escapeHtml(entry.id)}">Delete</button></div></div>`).join("") : '<p class="py-4 text-sm text-slate-500">No addresses are blacklisted.</p>';
  }

  async function loadNetwork() {
    if (ipView.loading) return;
    ipView.loading = true;
    ipView.loaded = false;
    for (const el of $$("[data-refresh-network], [data-open-network-dialog], #network-defaults-form fieldset, #ip-blacklist-form button")) el.disabled = true;
    for (const id of ["network-loading", "network-pools-loading"]) $("#" + id).classList.remove("hidden");
    for (const id of ["ip-table-wrap", "ip-bulk-toolbar", "network-pool-grid", "network-error", "network-empty", "network-pools-empty"]) $("#" + id).classList.add("hidden");
    setText("#network-summary", "Refreshing inventory…");
    setText("#ip-blacklist-list", "Loading allocation blocks…");
    try {
      const responses = await Promise.allSettled(["network/pools", "network/addresses", "settings", "host", "network/blacklist", "auth/me"]
        .map(path => api("/api/v1/" + path, {timeoutMs:15000})));
      const [pools, addresses, defaults, node, blocks, account] = responses;
      const labels = ["IP pools", "Addresses", "Defaults", "Uplink", "Allocation blocks", "Permissions"];
      const errors = responses.flatMap((r, i) => r.status === "rejected" ? [labels[i] + " · " + r.reason.message] : []);
      const auth = account.value?.data || account.value;
      const can = permission => auth?.permissions?.includes("*") || auth?.permissions?.includes(permission);
      ipView.writable = Boolean(can("network:write"));
      if (errors.length) {
        setText("#network-error", errors.join("  /  "));
        $("#network-error").classList.remove("hidden");
      }
      for (const button of $$("[data-open-network-dialog]")) button.disabled = !ipView.writable;
      if (blocks.status === "fulfilled") {
        renderIpBlacklist(listPayload(blocks.value).items);
        for (const button of $$("#ip-holds button")) button.disabled = !ipView.writable;
      } else setText("#ip-blacklist-list", "Allocation blocks unavailable.");
      const settings = defaults.value?.settings || defaults.value?.data || defaults.value || {};
      const network = settings.network || settings;
      const form = $("#network-defaults-form");
      if (defaults.status === "fulfilled" && form.dataset.dirty !== "true") {
        state.defaultQuotaBytes = settings.default_traffic_quota_bytes ?? settings.network?.default_traffic_quota_bytes ?? null;
        fillForm(form, {...network, default_traffic_quota_gb: quotaGiB(state.defaultQuotaBytes)});
      }
      $("fieldset", form).disabled = defaults.status !== "fulfilled" || !can("settings:write");
      form.elements.allow_unlimited_traffic.disabled = auth?.admin?.role !== "super_admin";

      const host = node.status === "fulfilled" ? extractHost(node.value) : {};
      const uplink = host.network || {};
      setText("#uplink-name", host.public_interface || "Unknown interface");
      setText("#uplink-status", uplink.online == null ? "Unknown" : uplink.online ? "Online" : "Offline");
      setText("#uplink-rx", uplink.rx_bps == null ? "—" : byteRate(uplink.rx_bps));
      setText("#uplink-tx", uplink.tx_bps == null ? "—" : byteRate(uplink.tx_bps));
      const facts = [["Main IP", host.primary_ip], ["Gateway", host.public_gateway], ["MTU", host.mtu], ["Default bridge", network.default_bridge]];
      $("#uplink-facts").innerHTML = facts.map(([name, value]) => `<div><dt>${name}</dt><dd class="font-mono">${escapeHtml(value || "—")}</dd></div>`).join("");

      state.ips = [];
      state.pools = [];
      if (pools.status !== "fulfilled" || addresses.status !== "fulfilled") {
        for (const id of ["ip-total", "ip-total-detail", "ip-used", "ip-free", "ip-reserved", "network-pool-count"]) setText("#" + id, "—");
        setText("#network-summary", "Inventory unavailable. Refresh to retry.");
        setLiveState("error", "Unavailable");
        return;
      }
      state.pools = listPayload(pools.value).items.map(normalizePool);
      const byId = new Map(state.pools.map(pool => [String(pool.id), pool]));
      state.ips = listPayload(addresses.value).items.map(item => {
        const ip = normalizeIp(item);
        const pool = byId.get(String(ip.pool_id || ip.poolId || ""));
        if (pool) Object.assign(ip, {pool:pool.name, cidr:pool.cidr, gateway:ip.gateway || pool.gateway,
          assignable:pool.enabled && ip.assignable !== false});
        ip.addressKey = ipSortKey(ip.address);
        ip.gatewayKey = ipSortKey(ip.gateway || "");
        return ip;
      });
      const count = status => state.ips.filter(ip => ip.status === status).length;
      const free = state.ips.filter(ip => ip.status === "free" && ip.assignable !== false && !ip.blacklisted).length;
      const v4 = state.ips.filter(ip => ip.family === "ipv4").length;
      setText("#ip-total", state.ips.length);
      setText("#ip-total-detail", `${v4} IPv4 · ${state.ips.length - v4} IPv6`);
      setText("#ip-free", free);
      setText("#ip-used", count("used"));
      setText("#ip-reserved", count("reserved") + count("main"));
      const blocked = count("free") - free;
      setText("#network-summary", `${state.pools.length} pool${state.pools.length === 1 ? "" : "s"} · ${blocked} unassigned addresses blocked or disabled${ipView.writable ? "" : " · Read only"}`);
      ipView.loaded = true;
      ipView.loading = false;
      renderNetworkPools();
      renderNetworkIps();
      setLiveState(errors.length ? "error" : "live", errors.length ? "Partial" : "Live");
    } finally {
      ipView.loading = false;
      for (const button of $$("[data-refresh-network]")) button.disabled = false;
      for (const id of ["network-loading", "network-pools-loading"]) $("#" + id).classList.add("hidden");
    }
  }

  async function changeReservations(ids, status) {
    if (!ipView.writable || ipView.writing || !ipView.loaded || !ids.length) return;
    const expected = status === "reserved" ? "free" : "reserved";
    const action = status === "reserved" ? "Reserve" : "Release";
    const approved = await confirmAction({
      title: `${action} ${ids.length} address${ids.length === 1 ? "" : "es"}?`,
      message: ids.join(", ") + (status === "free" ? ". Released addresses may be allocated to a VM." : ". Reserved addresses will be unavailable to new VMs."),
      confirmLabel: action, danger: status === "free",
    });
    if (!approved || ipView.writing || !ipView.loaded) return;
    ipView.writing = true;
    renderNetworkIps();
    for (const button of $$("[data-refresh-network]")) button.disabled = true;
    const errors = [];
    const result = $("#ip-result");
    result.classList.remove("hidden");
    result.dataset.error = "false";
    try {
      // Address changes can trigger host firewall reconciliation. Serialize them.
      for (const [index, id] of ids.entries()) {
        result.textContent = `Updating ${index + 1} of ${ids.length}…`;
        try {
          await api(`/api/v1/network/addresses/${encodeURIComponent(id)}`, {
            method:"PATCH", body:{ status, expected_status:expected }, timeoutMs:30000,
          });
        } catch (error) {
          errors.push(id + " · " + error.message);
        }
      }
      result.dataset.error = String(Boolean(errors.length));
      result.textContent = `${ids.length - errors.length} of ${ids.length} updates confirmed. ${errors.length ? errors.length + " unconfirmed. " + errors.slice(0,3).join(" / ") : ""}`;
    } finally {
      ipView.writing = false;
      await loadNetwork();
    }
  }

  async function initNetwork() {
    const reset = () => { ipView.page = 0; renderNetworkIps(); };
    $("#ip-search").addEventListener("input", reset);
    for (const filter of $$("#ip-status-filter, #ip-family-filter, #ip-page-size")) filter.addEventListener("change", reset);
    $("#ip-prev").addEventListener("click", () => { ipView.page--; renderNetworkIps(); });
    $("#ip-next").addEventListener("click", () => { ipView.page++; renderNetworkIps(); });
    for (const button of $$("[data-ip-sort]")) button.addEventListener("click", () => {
      ipView.direction = ipView.sort === button.dataset.ipSort ? -ipView.direction : 1;
      ipView.sort = button.dataset.ipSort;
      for (const th of $$("#ip-table-wrap th")) th.removeAttribute("aria-sort");
      button.closest("th").setAttribute("aria-sort", ipView.direction === 1 ? "ascending" : "descending");
      reset();
    });
    $("#ip-table-body").addEventListener("click", event => {
      const button = event.target.closest("[data-ip-status]");
      if (button) changeReservations([button.dataset.ipId], button.dataset.ipStatus);
      const copy = event.target.closest("[data-copy]");
      if (copy) copyText(copy.dataset.copy, "IP address copied");
    });
    $("#ip-table-body").addEventListener("change", updateIpBulk);
    $("#select-all-ips").addEventListener("change", event => {
      for (const input of $$("[data-select-ip]:enabled")) input.checked = event.target.checked;
      updateIpBulk();
    });
    for (const button of $$("[data-ip-bulk]")) button.addEventListener("click", () => {
      const reserve = button.dataset.ipBulk === "reserve";
      const ids = $$("[data-select-ip]:enabled:checked")
        .filter(input => input.dataset.status === (reserve ? "free" : "reserved"))
        .map(input => input.dataset.selectIp);
      changeReservations(ids, reserve ? "reserved" : "free");
    });
    for (const button of $$("[data-refresh-network]")) button.addEventListener("click", loadNetwork);
    for (const button of $$("[data-open-network-dialog]")) button.addEventListener("click", () => $("#network-dialog").showModal());
    for (const button of $$("[data-close-network-dialog]")) button.addEventListener("click", () => $("#network-dialog").close());
    $("#network-range-form").addEventListener("submit", async event => {
      event.preventDefault();
      const form = event.currentTarget;
      const values = formObject(form);
      const submit = $("button[type=submit]", form);
      const errorBox = $("#network-dialog-error");
      submit.disabled = true;
      errorBox.classList.add("hidden");
      try {
        await api("/api/v1/network/pools", {method:"POST", body:{
          name:values.name.trim(), cidr:values.cidr.trim(), gateway:values.gateway.trim() || null,
          scope:values.scope, bridge:values.bridge.trim() || null, vlan_id:values.vlan_id ? Number(values.vlan_id) : null,
          mtu:Number(values.mtu), enabled:true, reserved:splitLines(values.reserved),
        }});
        form.reset();
        $("#network-dialog").close();
        toast("IP range added", "success");
        await loadNetwork();
      } catch (error) {
        errorBox.textContent = error.message;
        errorBox.classList.remove("hidden");
      } finally { submit.disabled = false; }
    });
    const defaults = $("#network-defaults-form");
    defaults.addEventListener("input", () => { defaults.dataset.dirty = "true"; });
    defaults.addEventListener("submit", async event => {
      event.preventDefault();
      const values = formObject(defaults);
      const submit = $("button[type=submit]", defaults);
      submit.disabled = true;
      try {
        const network = {
          dns_servers:splitLines(values.dns_servers), default_port_limit_mbps:Number(values.default_port_limit_mbps),
          ...defaultQuotaUpdate(values.default_traffic_quota_gb, state.defaultQuotaBytes),
          default_bridge:values.default_bridge,
        };
        if (!defaults.elements.allow_unlimited_traffic.disabled) network.allow_unlimited_traffic = Boolean(values.allow_unlimited_traffic);
        const saved = await api("/api/v1/settings", {method:"PATCH", body:{network}});
        state.defaultQuotaBytes = saved.settings.network.default_traffic_quota_bytes ?? null;
        defaults.dataset.dirty = "false";
        toast("Network defaults saved", "success");
      } catch (error) { toast(error.message, "error", error.requestId); }
      finally { submit.disabled = false; }
    });
    $("#ip-blacklist-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; const values = formObject(form); try { await api("/api/v1/network/blacklist", { method: "POST", body: { cidr: values.cidr, reason: values.reason, source: "manual", enabled: true, expires_at: null, metadata: {} } }); form.reset(); toast("Address blacklisted", "success"); await loadNetwork(); } catch (error) { toast(error.message, "error", error.requestId); } });
    document.addEventListener("click", async (event) => { const toggle = event.target.closest("[data-blacklist-toggle]"); const remove = event.target.closest("[data-blacklist-delete]"); if (!toggle && !remove) return; const recordId = toggle?.dataset.blacklistToggle || remove?.dataset.blacklistDelete; if (remove) { const approved = await confirmAction({ title: "Delete blacklist entry?", message: "The address may be assigned to a VM again.", confirmLabel: "Delete entry" }); if (!approved) return; } try { if (toggle) await api(`/api/v1/network/blacklist/${encodeURIComponent(recordId)}`, { method: "PATCH", body: { enabled: toggle.dataset.enabled !== "true" } }); else await api(`/api/v1/network/blacklist/${encodeURIComponent(recordId)}`, { method: "DELETE" }); toast(toggle ? "Blacklist updated" : "Blacklist entry deleted", "success"); await loadNetwork(); } catch (error) { toast(error.message, "error", error.requestId); } });
    await loadNetwork();
  }

  function normalizeImage(item = {}) {
    const available = item.available ?? Boolean(item.local_path || item.path);
    const status = item.status || item.state || (available ? "ready" : "missing");
    return { ...item, id: item.id || item.slug || item.filename, name: imageLabel(item), status, mode: imageMode(item), architecture: item.architecture || item.arch || "x86_64", sizeBytes: finite(item.size_bytes || item.size), checksum: item.sha256 || item.checksum_sha256 || item.checksum || "", guestAgent: Boolean(item.guest_agent ?? item.supports_guest_agent), guestTools: item.guest_tools || null, uefi: Boolean(item.uefi ?? item.supports_uefi), cloudInit: Boolean(item.cloud_init ?? item.supports_cloud_init), available, verifiedAt: item.verified_at || item.metadata?.verified_at || null };
  }

  function renderImages() {
    const query = $("#image-library-search")?.value.trim().toLowerCase() || "";
    const stateFilter = $("#image-state-filter")?.value || ""; const modeFilter = $("#image-mode-filter")?.value || "";
    const filtered = state.images.filter((image) => (!query || [image.name, image.slug, image.os_family, image.version, image.architecture].join(" ").toLowerCase().includes(query)) && (!stateFilter || image.status === stateFilter) && (!modeFilter || image.mode === modeFilter));
    $("#images-empty")?.classList.toggle("hidden", state.images.length > 0); $("#images-no-results")?.classList.toggle("hidden", !state.images.length || filtered.length > 0);
    const grid = $("#image-grid"); if (!grid) return;
    grid.classList.toggle("hidden", filtered.length === 0);
    grid.innerHTML = filtered.length ? window.VexaAdmin.imageTable(filtered, { bytes, relativeTime, statusBadge }) : "";
  }

  async function loadImages() {
    $("#images-loading")?.classList.remove("hidden"); $("#images-error")?.classList.add("hidden");
    try { const payload = await apiFirst(["/api/v1/isos", "/api/v1/images"]); state.images = listPayload(payload).items.map(normalizeImage); window.VexaImagePresets?.load(payload?.templates || [], state.images); setText("#image-summary", `${state.images.filter((item) => item.status === "ready").length} ready · ${state.images.filter((item) => item.status === "downloading").length} downloading · ${state.images.filter((item) => ["missing", "error"].includes(item.status)).length} unavailable`); renderImages(); setLiveState("live", "Live"); }
    catch (error) { $("#images-error")?.classList.remove("hidden"); setText("#images-error-message", `${error.message}${error.requestId ? ` · Request ${error.requestId}` : ""}`); setLiveState("error", "Unavailable"); }
    finally { $("#images-loading")?.classList.add("hidden"); }
  }

  function setImageSource(type) {
    $$('[data-image-source]').forEach((section) => section.classList.toggle("hidden", section.dataset.imageSource !== type));
    const url = $("#image-url");
    const file = $("#image-file");
    const path = $("#image-path");
    const checksum = $("#image-import-form [name='sha256']");
    for (const [input, source] of [[url, "url"], [file, "upload"], [path, "local"]]) {
      if (!input) continue;
      input.required = type === source;
      input.disabled = type !== source;
    }
    if (checksum) checksum.required = type === "url" || Boolean(checksum.form?.elements.namedItem("template_id")?.value);
  }

  async function uploadImage(formData, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest(); xhr.open("POST", "/api/v1/isos/upload"); xhr.responseType = "json"; xhr.setRequestHeader("Accept", "application/json"); const csrf = csrfToken(); if (csrf) xhr.setRequestHeader("X-CSRF-Token", csrf);
      xhr.upload.addEventListener("progress", (event) => { if (event.lengthComputable) onProgress(event.loaded * 100 / event.total); });
      xhr.addEventListener("load", () => { if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.response); else { const detail = xhr.response?.error || {}; reject(new ApiError(detail.message || `Upload failed with status ${xhr.status}`, xhr.status, detail.code, detail.request_id)); } }); xhr.addEventListener("error", () => reject(new ApiError("The upload connection failed."))); xhr.send(formData);
    });
  }

  async function initImages() {
    $("#image-library-search")?.addEventListener("input", renderImages); $("#image-state-filter")?.addEventListener("change", renderImages); $("#image-mode-filter")?.addEventListener("change", renderImages);
    $$('[data-rescan-images]').forEach((button) => button.addEventListener("click", loadImages));
    $$('[data-open-image-dialog]').forEach((button) => button.addEventListener("click", () => $("#image-dialog")?.showModal())); $$('[data-close-image-dialog]').forEach((button) => button.addEventListener("click", () => $("#image-dialog")?.close()));
    $("[data-clear-image-filters]")?.addEventListener("click", () => { $("#image-library-search").value = ""; $("#image-state-filter").value = ""; $("#image-mode-filter").value = ""; renderImages(); });
    $$('input[name="source_type"]').forEach((input) => input.addEventListener("change", () => setImageSource(input.value)));
    setImageSource($('input[name="source_type"]:checked')?.value || "url");
    document.addEventListener("click", async (event) => {
      const button = event.target.closest("[data-image-action]");
      if (!button || button.disabled) return;
      const image = state.images.find((item) => String(item.id) === button.dataset.imageId);
      const originalLabel = button.textContent;
      try {
        if (button.dataset.imageAction === "delete") {
          const approved = await confirmAction({ title: `Delete ${image?.name || "image"}?`, message: "Only the catalog entry is removed. Local image files and existing VM disks are not changed.", phrase: image?.name || "", confirmLabel: "Delete entry" });
          if (!approved) return;
          await apiFirst([`/api/v1/isos/${encodeURIComponent(button.dataset.imageId)}`, `/api/v1/images/${encodeURIComponent(button.dataset.imageId)}`], { method: "DELETE" });
          toast("Catalog entry deleted", "success");
        } else if (button.dataset.imageAction === "verify") {
          button.disabled = true;
          button.textContent = image?.source_url && !image?.available ? "Downloading…" : "Verifying…";
          await apiFirst([`/api/v1/isos/${encodeURIComponent(button.dataset.imageId)}/verify`, `/api/v1/images/${encodeURIComponent(button.dataset.imageId)}/verify`], { method: "POST", body: {} });
          toast(image?.source_url && !image?.available ? "Remote image downloaded and verified" : "Image checksum verified", "success");
        }
        await loadImages();
      } catch (error) {
        toast(error.message, "error", error.requestId);
      } finally {
        if (button.isConnected) { button.disabled = false; button.textContent = originalLabel; }
      }
    });
    $("#image-import-form")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form.hasAttribute("aria-busy") || !form.reportValidity()) return;
      const values = formObject(form);
      form.setAttribute("aria-busy", "true");
      const submit = form.querySelector("button[type='submit']");
      if (submit) submit.disabled = true;
      const source = values.source_type;
      const progress = $("#image-import-progress");
      const errorBox = $("#image-dialog-error");
      errorBox?.classList.add("hidden");
      progress?.classList.remove("hidden");
      setText("#image-progress-label", source === "url" ? "Preparing secure download…" : "Uploading…");
      setText("#image-progress-percent", "0%");
      try {
        let response;
        if (source === "upload") {
          const data = new FormData();
          for (const [key, value] of new FormData(form).entries()) {
            if (key !== "source_type") data.append(key, value);
          }
          response = await uploadImage(data, (value) => {
            setProgress("#image-progress-bar", value);
            setText("#image-progress-percent", `${Math.round(value)}%`);
          });
        } else {
          const checksum = String(values.sha256 || "").trim();
          if (source === "url" && !/^[a-fA-F0-9]{64}$/.test(checksum)) {
            throw new ApiError("A 64-character SHA-256 checksum is required for remote downloads.");
          }
          response = await api("/api/v1/isos", {
            method: "POST",
            headers: { "Idempotency-Key": randomUuid() },
            body: {
              source_url: source === "url" ? (values.url || null) : null,
              local_path: source === "local" ? (values.path || null) : null,
              name: values.name,
              slug: values.slug,
              template_id: values.template_id || null,
              driver_image_id: values.driver_image_id || null,
              windows_image_index: values.windows_image_index ? Number(values.windows_image_index) : null,
              version: null,
              os_family: values.os_family || "unknown",
              architecture: values.architecture,
              install_mode: String(values.provisioning_mode).replaceAll("-", "_"),
              checksum_sha256: checksum || null,
              size_bytes: null,
              supports_guest_agent: Boolean(values.guest_agent),
              supports_cloud_init: values.provisioning_mode === "cloud-init",
              uefi: Boolean(values.uefi),
              enabled: true,
              metadata: {
                ...(values.guest_tools_provisioner ? { guest_tools_provisioner: values.guest_tools_provisioner } : {}),
                ...(values.signed_virtio_serial_driver ? { virtio_serial_driver: "installed_signed" } : {}),
              },
            },
          });
          if (source === "url" || source === "local") {
            const image = response?.data?.image || response?.image;
            if (!image?.id) throw new ApiError("The server did not return the image identifier.");
            setProgress("#image-progress-bar", 15);
            setText("#image-progress-label", source === "url" ? "Downloading and verifying SHA-256…" : "Hashing and verifying local image…");
            setText("#image-progress-percent", source === "url" ? "Secure" : "Verifying");
            response = await api(`/api/v1/isos/${encodeURIComponent(image.id)}/verify`, { method: "POST", body: {} });
            setProgress("#image-progress-bar", 100);
            setText("#image-progress-percent", "Verified");
          }
        }
        if (response?.operation || response?.data?.operation) {
          await followOperation(response?.data || response, (operation) => {
            setProgress("#image-progress-bar", operation.progress || 5);
            setText("#image-progress-label", operation.message || operation.status);
          });
        }
        form.reset();
        setImageSource("url");
        $("#image-dialog")?.close();
        toast(source === "url" ? "Remote image downloaded and verified" : source === "local" ? "Local image verified" : "Image import accepted", "success");
        await loadImages();
      } catch (error) {
        if (errorBox) {
          errorBox.textContent = `${error.message}${error.requestId ? ` · ${error.requestId}` : ""}`;
          errorBox.classList.remove("hidden");
        }
      } finally {
        form.removeAttribute("aria-busy");
        if (submit) submit.disabled = false;
        progress?.classList.add("hidden");
        setProgress("#image-progress-bar", 0);
        setText("#image-progress-label", "Uploading…");
        setText("#image-progress-percent", "0%");
      }
    });
    await loadImages();
  }

  function settingsValues(settings, section) {
    const nested = settings[section] || {};
    return { ...settings, ...nested };
  }

  function showSettingsTab(name) {
    $$('[data-settings-tab]').forEach((button) => {
      const active = button.dataset.settingsTab === name;
      if (active) {
        button.setAttribute("aria-current", "page");
        button.scrollIntoView({ block: "nearest", inline: "nearest" });
      } else button.removeAttribute("aria-current");
    });
    $$('[data-settings-panel]').forEach((panel) => panel.classList.toggle("hidden", panel.dataset.settingsPanel !== name));
    history.replaceState(null, "", `${location.pathname}#${name}`);
    if (!state.settingsReady && ["api", "users", "updates"].includes(name)) return;
    if (name === "api") loadApiKeys();
    if (name === "updates") loadUpdates();
    if (name === "users") loadAdmins();
    if (name === "storage") window.VexaAdmin.storage(bytes);
  }

  async function loadSettings() {
    try {
      const [payload, authPayload] = await Promise.all([api("/api/v1/settings", { timeoutMs: 10000 }), api("/api/v1/auth/me", { timeoutMs: 10000 })]);
      const settings = payload?.data || payload?.settings || payload || {};
      state.auth = authPayload?.data || authPayload || {};
      const permissions = asArray(state.auth.permissions);
      const allows = (permission) => permissions.includes("*") || permissions.includes(permission);
      if (!state.settingsReady) {
        state.settingsReady = true;
        if (["api", "users", "updates"].includes(location.hash.slice(1))) showSettingsTab(location.hash.slice(1));
      }
      $("#settings-alert")?.classList.add("hidden");
      for (const form of $$('[data-settings-form]')) {
        if (form.dataset.dirty === "true") continue;
        const section = form.dataset.settingsForm;
        if (section === "account") continue;
        const values = settingsValues(settings, section);
        if (section === "storage") fillForm(form, { ...values, snapshot_retention: values.snapshot_retention ?? values.backups?.snapshot_retention, backup_compression: values.backup_compression ?? values.backups?.compression, backup_target: values.backup_target ?? values.backups?.target, verify_backups: values.verify_backups ?? values.backups?.verify });
        else if (section === "network") {
          state.defaultQuotaBytes = values.default_traffic_quota_bytes ?? null;
          fillForm(form, { ...values, dns_servers: values.dns_servers || settings.network?.dns_servers || [], default_traffic_quota_gb: quotaGiB(state.defaultQuotaBytes) });
        }
        else fillForm(form, values);
        form.dataset.dirty = "false";
        form.inert = false;
        $$('input, select, textarea, button[type="submit"]', form).forEach(control => { control.disabled = !allows("settings:write"); });
      }
      fillForm($("#account-form"), { username: state.auth.admin?.username || "admin" });
      $$('input[name="scopes"]', $("#api-key-form") || document).forEach((input) => {
        input.disabled = !allows(input.value);
        input.closest("label")?.classList.toggle("opacity-40", input.disabled);
      });
      $$('[data-open-api-key-dialog]').forEach((button) => { button.disabled = !allows("api_keys:write"); });
      $("#admins-read-only")?.classList.toggle("hidden", allows("admins:write"));
      setText("#encryption-key-status", "An environment-owned AES-256-GCM key protects recoverable guest credentials.");
      const runtime = settings.runtime || {};
      setText("#settings-runtime-libvirt", runtime.libvirt_uri || "Not reported");
      setText("#settings-runtime-backend", runtime.hypervisor_mode ? `${String(runtime.hypervisor_mode).toUpperCase()} backend` : "Not reported");
      setText("#settings-runtime-bridge", runtime.network_bridge || "Not reported");
      setText("#settings-runtime-console", runtime.vnc_ttl_seconds ? `Loopback-only VNC relay · ${runtime.vnc_ttl_seconds / 60} minute token` : "Loopback-only VNC relay");
      setText("#settings-runtime-vm-storage", runtime.vm_storage || "Not reported");
      setText("#settings-runtime-iso-storage", runtime.iso_storage || "Not reported");
      setText("#settings-runtime-cloud-init-storage", runtime.cloud_init_storage || "Not reported");
      setText("#settings-summary", `${settings.general?.node_name || "Local node"} · ${allows("settings:write") ? "Changes are audited" : "Read only"}`);
      const canManageHostNetworkSecurity = allows("network:write");
      $("#host-network-security-panel").inert = true;
      $("#host-network-security-panel")?.classList.toggle("opacity-60", !canManageHostNetworkSecurity);
      try {
        const networkSecurity = await api("/api/v1/network/security", { timeoutMs: 10000 });
        const profile = networkSecurity?.data?.profile || networkSecurity?.profile || {};
        $("#host-network-security-panel").inert = false;
        $$("#host-network-security-panel input, #save-host-network-security").forEach(control => { control.disabled = !canManageHostNetworkSecurity; });
        const ownershipToggle = $("#ip-ownership-guard-enabled"); if (ownershipToggle) { ownershipToggle.checked = profile.ip_ownership_guard_enabled !== false; ownershipToggle.dataset.original = String(ownershipToggle.checked); }
        const toggle = $("#bcp38-enabled"); if (toggle) { toggle.checked = profile.bcp38_enabled === true; toggle.dataset.original = String(toggle.checked); }
        setText("#ip-ownership-guard-state", profile.last_error ? `Not applied: ${profile.last_error}` : profile.ip_ownership_guard_enabled !== false ? `Enabled · revision ${profile.revision}${profile.applied_revision === profile.revision ? " applied" : " pending"}` : "Disabled · managed-pool ownership is not enforced");
        setText("#bcp38-state", profile.last_error ? `Not applied: ${profile.last_error}` : profile.bcp38_enabled ? `Enabled · revision ${profile.revision}${profile.applied_revision === profile.revision ? " applied" : " pending"}` : "Disabled · no BCP38 packet filtering is active");
      } catch (error) { setText("#ip-ownership-guard-state", error.message); setText("#bcp38-state", error.message); }
      setLiveState("live", "Saved");
    } catch (error) {
      if (!state.settingsReady && state.auth) {
        state.settingsReady = true;
        const tab = location.hash.slice(1);
        if (["api","users","updates"].includes(tab)) showSettingsTab(tab);
      }
      setText("#settings-summary", "Some settings are unavailable");
      const alert = $("#settings-alert"); if (alert) { alert.textContent = `${error.message}${error.requestId ? ` · Request ${error.requestId}` : ""}`; alert.classList.remove("hidden"); } setLiveState("error", "Unavailable"); }
  }

  async function loadApiKeys() {
    const loading = $("#api-keys-loading"); loading?.classList.remove("hidden");
    try {
      const keys = listPayload(await api("/api/v1/api-keys")).items; const target = $("#api-keys-list");
      $("#api-keys-empty")?.classList.toggle("hidden", keys.length > 0);
      const permissions = asArray(state.auth?.permissions);
      const writable = permissions.includes("*") || permissions.includes("api_keys:write");
      if (target) target.innerHTML = keys.length ? window.VexaAdmin.keyTable(keys, writable) : "";
    } catch (error) {
      $("#api-keys-empty")?.classList.add("hidden");
      setText("#api-keys-list", error.message);
    }
    finally { loading?.classList.add("hidden"); }
  }

  function adminRoleLabel(role) {
    return ({ super_admin: "Super administrator", admin: "Administrator", read_only: "Read-only auditor" })[role] || String(role || "Unknown").replaceAll("_", " ");
  }

  const adminPermissionLabels = {
    "host:read": "View node health", "vms:read": "View virtual machines",
    "vms:create": "Create virtual machines", "vms:edit": "Edit VM identity and policy",
    "vms:power": "Power and suspend VMs", "vms:reinstall": "Rebuild / reinstall VMs",
    "vms:resources:write": "Change CPU, RAM, disk or speed", "vms:traffic:write": "Change or reset traffic quota",
    "vms:network:write": "Change VM networking and firewall", "vms:delete": "Delete virtual machines",
    "vms:snapshots:write": "Manage VM snapshots", "vms:password:read": "Reveal stored VM passwords",
    "vms:recovery": "Offline disk recovery", "vms:console:read": "Console screenshots", "vms:console:write": "Console keyboard input",
    "vms:password:write": "Change VM passwords", "vms:vnc": "Open VNC consoles",
    "network:read": "View node networks", "network:write": "Manage node networks and IPs",
    "isos:read": "View images and ISOs", "isos:write": "Manage images and ISOs",
    "settings:read": "View settings", "settings:write": "Change settings",
    "admins:read": "View administrators", "api_keys:read": "View API keys",
    "api_keys:write": "Manage API keys", "audit:read": "View audit logs",
    "updates:read": "View available updates", "jobs:read": "View operations",
    "jobs:write": "Cancel operations",
  };

  function adminPermissionInputs(available, selected, disabled = false) {
    const granted = new Set(asArray(selected));
    return asArray(available).map((permission) => `<label class="flex items-start gap-2 rounded-lg border border-white/[.06] p-2 text-xs text-slate-300"><input type="checkbox" data-admin-permission value="${escapeHtml(permission)}" ${granted.has(permission) ? "checked" : ""} ${disabled ? "disabled" : ""}><span>${escapeHtml(adminPermissionLabels[permission] || permission)}</span></label>`).join("");
  }

  async function loadAdmins() {
    const loading = $("#admins-loading"); loading?.classList.remove("hidden");
    try {
      const response = await api("/api/v1/admins");
      const admins = listPayload(response).items;
      const grantable = asArray(response?.grantable_permissions || Object.keys(adminPermissionLabels));
      state.adminGrantablePermissions = grantable;
      const createPermissions = $("[data-admin-create-permissions]");
      if (createPermissions && !createPermissions.children.length) {
        createPermissions.innerHTML = adminPermissionInputs(grantable, [], true);
      }
      const target = $("#admins-list");
      const permissions = asArray(state.auth?.permissions);
      const writable = permissions.includes("*") || permissions.includes("admins:write");
      const currentId = state.auth?.admin?.id || "";
      $$('[data-open-admin-dialog]').forEach(button => { button.disabled = !writable; });
      $("#admins-empty")?.classList.toggle("hidden", admins.length > 0);
      if (target) target.innerHTML = admins.map((admin) => {
        const isCurrent = admin.id === currentId;
        const roleOptions = ["super_admin", "admin", "read_only"].map((role) => `<option value="${role}" ${admin.role === role ? "selected" : ""}>${escapeHtml(adminRoleLabel(role))}</option>`).join("");
        const customDisabled = !writable || admin.role === "super_admin" || admin.uses_role_defaults;
        return `<div class="py-5" data-admin-row="${escapeHtml(admin.id)}"><div class="flex flex-col gap-3"><div class="min-w-0"><div class="flex flex-wrap items-center gap-2"><p class="font-normal text-slate-100" data-admin-username>${escapeHtml(admin.username)}</p>${isCurrent ? '<span class="badge border-orbit-300/20 text-orbit-200">Current account</span>' : ""}${admin.enabled ? '<span class="badge border-emerald-300/20 text-emerald-200">Enabled</span>' : '<span class="badge border-rose-300/20 text-rose-200">Disabled</span>'}</div><p class="mt-1 text-xs text-slate-600">Created ${dateTime(admin.created_at)}${admin.last_login_at ? ` · Last login ${dateTime(admin.last_login_at)}` : " · Never signed in"}</p></div><div class="flex flex-col flex-wrap gap-3 sm:flex-row sm:items-end"><label><span class="label">Access level</span><select class="field min-w-52" data-admin-role ${writable ? "" : "disabled"}>${roleOptions}</select></label><label class="flex h-[2.25rem] items-center gap-2 rounded-md border border-white/[.08] px-3 text-sm text-slate-300"><input type="checkbox" data-admin-enabled ${admin.enabled ? "checked" : ""} ${writable ? "" : "disabled"}>Enabled</label><div class="flex flex-wrap gap-2"><button type="button" class="btn-secondary px-3 py-2" data-save-admin ${writable ? "" : "disabled"}>Save</button>${isCurrent ? "" : `<button type="button" class="btn-secondary px-3 py-2" data-reset-admin-password data-admin-name="${escapeHtml(admin.username)}" ${writable ? "" : "disabled"}>Password</button><button type="button" class="btn-danger px-3 py-2" data-delete-admin data-admin-name="${escapeHtml(admin.username)}" ${writable ? "" : "disabled"}>Delete</button>`}</div></div></div><details class="mt-4 rounded-xl border border-white/[.07] p-3"><summary class="cursor-pointer text-sm text-slate-300">Fine-grained privileges</summary><label class="mt-3 flex items-center gap-2 text-xs text-slate-400"><input type="checkbox" data-admin-role-defaults ${admin.uses_role_defaults ? "checked" : ""} ${!writable || admin.role === "super_admin" ? "disabled" : ""}>Use role defaults</label><div data-admin-permissions class="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-3 ${customDisabled ? "opacity-40" : ""}">${adminPermissionInputs(grantable, admin.permissions.includes("*") ? grantable : admin.permissions, customDisabled)}</div></details></div>`;
      }).join("");
    } catch (error) {
      $("#admins-empty")?.classList.add("hidden");
      setText("#admins-list", error.message);
      $$('[data-open-admin-dialog]').forEach(button => { button.disabled = true; });
    } finally { loading?.classList.add("hidden"); }
  }

  function updateSelectionState() {
    const selected = $$('[data-update-component]:checked').length;
    const accepted = Boolean($("#updates-maintenance")?.checked);
    const canApprove = state.updates?.activation_executor_available === true
      && (asArray(state.auth?.permissions).includes("*") || asArray(state.auth?.permissions).includes("updates:write"))
      && state.auth?.admin?.role === "super_admin";
    $("#approve-update")?.toggleAttribute("disabled", !canApprove || !accepted || selected === 0);
  }

  function updateRollbackSelectionState() {
    const accepted = Boolean($("#updates-rollback-maintenance")?.checked);
    const canApprove = state.updates?.enabled !== false
      && state.updates?.activation_executor_available === true
      && Boolean(state.updates?.rollback_point)
      && (asArray(state.auth?.permissions).includes("*") || asArray(state.auth?.permissions).includes("updates:write"))
      && state.auth?.admin?.role === "super_admin";
    $("#approve-rollback")?.toggleAttribute("disabled", !canApprove || !accepted);
  }

  function renderUpdates(payload = {}) {
    const update = payload?.data || payload || {};
    state.updates = update;
    const snapshot = update.state || {};
    const release = snapshot.release || null;
    const disabled = $("#updates-disabled");
    if (disabled) {
      disabled.textContent = update.enabled === false ? (update.reason || "Signed updates are disabled on this node.") : "";
      disabled.classList.toggle("hidden", update.enabled !== false);
    }
    setText("#updates-current", update.current_version || snapshot.current_version || "Unknown");
    setText("#updates-latest", release?.tag || "Not checked");
    setText("#updates-signer", release ? `${release.signer_key_id} · ${release.manifest_sha256}` : "Not checked");
    setText("#updates-executor", update.activation_executor_available ? "Installed and ready" : "Unavailable (activation remains blocked)");
    const executorStatus = update.latest_executor_status || asArray(update.executor_statuses)[0] || null;
    setText("#updates-executor-state", executorStatus
      ? `${String(executorStatus.outcome || "unknown").replace(/_/g, " ")} · ${executorStatus.phase || "unknown phase"} · ${executorStatus.message || "No detail"} · ${dateTime(executorStatus.updated_at)}`
      : "No operation has been recorded.");
    $("#check-updates")?.toggleAttribute("disabled", update.enabled === false || !(asArray(state.auth?.permissions).includes("*") || asArray(state.auth?.permissions).includes("updates:write")));
    const staged = new Map(asArray(snapshot.staged).map((item) => [item.component, item]));
    const components = asArray(release?.manifest?.components);
    const target = $("#updates-components");
    if (target) target.innerHTML = components.length ? components.map((item) => {
      const delivery = item.delivery || {};
      const archive = delivery.type === "signed_archive";
      const stagedItem = staged.get(item.component);
      const packages = asArray(delivery.packages).map((entry) => `${entry.name}=${entry.candidate_version}`).join(", ");
      const canStage = update.enabled !== false && asArray(state.auth?.permissions).some(grant => ["*", "updates:write"].includes(grant));
      const ready = !archive || Boolean(stagedItem);
      return `<div class="rounded-xl border border-white/[.07] bg-white/[.02] p-4"><div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between"><label class="flex min-w-0 items-start gap-3"><input type="checkbox" class="mt-1 h-4 w-4" data-update-component="${escapeHtml(item.component)}" ${ready && canStage && state.auth?.admin?.role === "super_admin" && update.activation_executor_available ? "" : "disabled"}><span><span class="block text-sm font-normal text-slate-200">${escapeHtml(item.component)} · ${escapeHtml(item.version)}</span><span class="mt-1 block break-all text-xs leading-5 text-slate-500">${archive ? (stagedItem ? `Verified archive staged · ${escapeHtml(stagedItem.sha256)}` : `Signed archive · ${bytes(delivery.size_bytes || 0)}`) : `Distribution packages · ${escapeHtml(packages || "manifest allowlist")}`}</span></span></label>${archive && !stagedItem ? `<button type="button" class="btn-secondary shrink-0" data-stage-update="${escapeHtml(item.component)}" ${canStage ? "" : "disabled"}>Verify &amp; stage</button>` : '<span class="badge shrink-0 border-emerald-300/20 text-emerald-200">Ready to select</span>'}</div></div>`;
    }).join("") : '<div class="rounded-xl border border-dashed border-white/10 p-6 text-center text-sm text-slate-500">Run a signed release check to see available components.</div>';
    $("#updates-approval")?.classList.toggle("hidden", components.length === 0);
    if ($("#updates-maintenance")) $("#updates-maintenance").checked = false;
    const rollback = update.rollback_point || null;
    $("#updates-rollback")?.classList.toggle("hidden", !rollback);
    setText("#updates-rollback-from", rollback?.release || "—");
    setText("#updates-rollback-to", rollback?.previous_release || "—");
    setText("#updates-rollback-size", rollback ? bytes(rollback.snapshot_size_bytes) : "—");
    setText("#updates-rollback-id", rollback ? `Activation ${rollback.activation_id}` : "");
    if ($("#updates-rollback-maintenance")) $("#updates-rollback-maintenance").checked = false;
    setText("#updates-state", snapshot.last_queued_request_id ? `Latest approval request: ${snapshot.last_queued_request_id}` : release ? "No component is selected by default. Review and select only what you intend to update." : "Release checks verify an Ed25519 signature and SHA-256 digests before any component can be selected.");
    updateSelectionState();
    updateRollbackSelectionState();
  }

  async function loadUpdates() {
    try {
      renderUpdates(await api("/api/v1/updates"));
    } catch (error) {
      state.updates = null;
      $("#updates-rollback")?.classList.add("hidden");
      $("#approve-update")?.setAttribute("disabled", "");
      $("#approve-rollback")?.setAttribute("disabled", "");
      setText("#updates-state", error.message);
      toast(error.message, "error", error.requestId);
    }
  }

  function settingBody(form) {
    const values = formObject(form);
    const section = form.dataset.settingsForm;
    const numeric = ["sample_interval_seconds", "metrics_retention_days", "cpu_overcommit_ratio", "memory_overcommit_ratio", "guest_agent_timeout_seconds", "min_free_disk_gb", "snapshot_retention", "mtu", "default_port_limit_mbps", "session_lifetime_minutes", "login_rate_limit", "api_rate_limit"];
    numeric.forEach((key) => { if (key in values && values[key] !== "") values[key] = finite(values[key]); });
    ["ntp_servers", "trusted_proxies", "admin_ip_allowlist", "dns_servers"].forEach((key) => { if (key in values) values[key] = splitLines(values[key]); });
    if ("default_traffic_quota_gb" in values) {
      Object.assign(values, defaultQuotaUpdate(values.default_traffic_quota_gb, state.defaultQuotaBytes));
      delete values.default_traffic_quota_gb;
    }
    return { [section]: values };
  }

  async function initSettings() {
    $$('[data-settings-form], #host-network-security-panel').forEach(panel => { panel.inert = true; });
    $$('[data-settings-tab]').forEach((button) => button.addEventListener("click", () => showSettingsTab(button.dataset.settingsTab)));
    $$('[data-settings-form]').forEach((form) => {
      form.addEventListener("input", () => { form.dataset.dirty = "true"; });
      if (form.id === "account-form") return;
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const submit = $("button[type='submit']", form);
        submit.disabled = true;
        try {
          const saved = await api("/api/v1/settings", { method: "PATCH", body: settingBody(form) });
          if (form.dataset.settingsForm === "network") {
            state.defaultQuotaBytes = saved.settings.network.default_traffic_quota_bytes ?? null;
          }
          form.dataset.dirty = "false";
          toast("Settings saved", "success");
          setLiveState("live", "Saved");
        } catch (error) { toast(error.message, "error", error.requestId); }
        finally { submit.disabled = false; }
      });
    });
    $("#account-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; const values = formObject(form); if (values.new_password && values.new_password !== values.confirm_password) { toast("New passwords do not match", "error"); return; } try { await apiFirst(["/api/v1/admin/credentials", "/api/v1/settings/credentials", "/api/v1/auth/credentials"], { method: "PUT", body: { username: values.username || null, current_password: values.current_password, new_password: values.new_password || null } }); form.reset(); form.elements.username.value = values.username; toast("Administrator account updated; please sign in again", "success"); window.setTimeout(() => location.assign("/login"), 1000); } catch (error) { toast(error.message, "error", error.requestId); } });
    $$('[data-open-admin-dialog]').forEach((button) => button.addEventListener("click", () => $("#admin-dialog")?.showModal()));
    $$('[data-close-admin-dialog]').forEach((button) => button.addEventListener("click", () => $("#admin-dialog")?.close()));
    $$('[data-close-admin-password-dialog]').forEach((button) => button.addEventListener("click", () => $("#admin-password-dialog")?.close()));
    $("#admin-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; if (!form.reportValidity()) return; const values = formObject(form); const errorBox = $("#admin-error"); errorBox?.classList.add("hidden"); if (values.password !== values.confirm_password) { if (errorBox) { errorBox.textContent = "Passwords do not match"; errorBox.classList.remove("hidden"); } return; } const useRoleDefaults = Boolean(form.elements.use_role_defaults?.checked); const permissions = $$('[data-admin-create-permissions] [data-admin-permission]:checked', form).map((input) => input.value); const submit = $("button[type='submit']", form); submit.disabled = true; try { await api("/api/v1/admins", { method: "POST", body: { username: values.username, password: values.password, role: values.role, use_role_defaults: useRoleDefaults, permissions: useRoleDefaults ? null : permissions } }); form.reset(); $("#admin-dialog")?.close(); toast("Administrator created", "success"); await loadAdmins(); } catch (error) { if (errorBox) { errorBox.textContent = `${error.message}${error.requestId ? ` · ${error.requestId}` : ""}`; errorBox.classList.remove("hidden"); } } finally { submit.disabled = false; } });
    $("#admin-password-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; if (!form.reportValidity()) return; const values = formObject(form); const errorBox = $("#admin-password-error"); errorBox?.classList.add("hidden"); if (values.password !== values.confirm_password) { if (errorBox) { errorBox.textContent = "Passwords do not match"; errorBox.classList.remove("hidden"); } return; } const submit = $("button[type='submit']", form); submit.disabled = true; try { await api(`/api/v1/admins/${encodeURIComponent(values.admin_id)}/credentials`, { method: "PUT", body: { username: null, password: values.password } }); form.reset(); $("#admin-password-dialog")?.close(); toast("Password changed and existing sessions revoked", "success"); await loadAdmins(); } catch (error) { if (errorBox) { errorBox.textContent = `${error.message}${error.requestId ? ` · ${error.requestId}` : ""}`; errorBox.classList.remove("hidden"); } } finally { submit.disabled = false; } });
    $$('[data-open-api-key-dialog]').forEach((button) => button.addEventListener("click", () => $("#api-key-dialog")?.showModal())); $$('[data-close-api-key-dialog]').forEach((button) => button.addEventListener("click", () => $("#api-key-dialog")?.close()));
    $("#api-key-form")?.addEventListener("submit", async event => {
      event.preventDefault();
      const form = event.currentTarget;
      if (form.dataset.saving === "true" || !form.reportValidity()) return;
      const values = formObject(form);
      const permissions = new FormData(form).getAll("scopes");
      const expires = unixSeconds(values.expires_at);
      const allowlist = splitLines(values.ip_allowlist);
      const errorBox = $("#api-key-error");
      const submit = $("button[type='submit']", form);
      errorBox.classList.add("hidden");
      try {
        if (!permissions.length) throw new ApiError("Choose at least one permission.");
        if (expires && expires <= Date.now() / 1000) throw new ApiError("Choose an expiry in the future.");
        const approved = await confirmAction({
          title: `Create key “${values.name}”?`,
          message: [permissions.join(", "), expires ? "Expires " + dateTime(expires) : "No expiration",
            allowlist.length ? "Allowed sources " + allowlist.join(", ") : "No source IP restrictions"].join(" · "),
          confirmLabel: "Create key", danger: false,
        });
        if (!approved) return;
        form.dataset.saving = "true";
        submit.disabled = true;
        const response = await api("/api/v1/api-keys", {
          method: "POST", body: { name: values.name, permissions, expires_at: expires, ip_allowlist: allowlist },
        });
        const result = response?.data || response;
        const secret = result?.token || result?.key || result?.secret;
        if (!secret) throw new ApiError("The API key was created but its one-time secret was not returned.");
        $("#api-key-dialog")?.close();
        form.reset();
        setText("#api-key-secret", secret);
        $("#api-key-secret-dialog")?.showModal();
        await loadApiKeys();
      } catch (error) {
        errorBox.textContent = error.message + (error.requestId ? " · " + error.requestId : "");
        errorBox.classList.remove("hidden");
      } finally { delete form.dataset.saving; submit.disabled = false; }
    });
    $("[data-copy-api-key]")?.addEventListener("click", () => copyText($("#api-key-secret")?.textContent || "", "API key copied"));
    $("[data-close-api-key-secret]")?.addEventListener("click", () => { setText("#api-key-secret", ""); $("#api-key-secret-dialog")?.close(); });
    $("#save-host-network-security")?.addEventListener("click", async () => { const ownershipToggle = $("#ip-ownership-guard-enabled"); const bcp38Toggle = $("#bcp38-enabled"); const ownershipEnabled = Boolean(ownershipToggle?.checked); const bcp38Enabled = Boolean(bcp38Toggle?.checked); if (!ownershipEnabled && ownershipToggle?.dataset.original === "true") { const approved = await confirmAction({ title: "Disable managed IP ownership protection?", message: "Guests could claim free, reserved, host-owned, or another VM's address from a managed subnet by changing their in-guest network configuration. Disable only when an equivalent upstream filter is already enforced.", confirmLabel: "Disable protection" }); if (!approved) { ownershipToggle.checked = true; return; } } if (bcp38Enabled && bcp38Toggle?.dataset.original !== "true") { const approved = await confirmAction({ title: "Enable full hypervisor BCP38 filtering?", message: "Guest packets with any source address not assigned in Vexa-VM will be dropped. This is host-only and adds broader packet-filtering cost than the managed-pool ownership guard.", confirmLabel: "Enable BCP38" }); if (!approved) { bcp38Toggle.checked = false; return; } } try { await api("/api/v1/network/security", { method: "PATCH", body: { ip_ownership_guard_enabled: ownershipEnabled, bcp38_enabled: bcp38Enabled } }); toast("Host network-security policy applied", "success"); await loadSettings(); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("#check-updates")?.addEventListener("click", async (event) => { const button = event.currentTarget; button.disabled = true; setText("#updates-state", "Fetching and verifying the signed release manifest…"); try { await api("/api/v1/updates/check", { method: "POST" }); toast("Signed release verified", "success"); await loadUpdates(); } catch (error) { setText("#updates-state", error.message); toast(error.message, "error", error.requestId); } finally { button.disabled = false; } });
    $("#updates-maintenance")?.addEventListener("change", updateSelectionState);
    $("#updates-rollback-maintenance")?.addEventListener("change", updateRollbackSelectionState);
    $("#updates-components")?.addEventListener("change", (event) => { if (event.target.matches("[data-update-component]")) updateSelectionState(); });
    $("#updates-components")?.addEventListener("click", async (event) => { const button = event.target.closest("[data-stage-update]"); if (!button) return; const release = state.updates?.state?.release; if (!release) return; button.disabled = true; button.textContent = "Staging…"; try { await api("/api/v1/updates/stage", { method: "POST", body: { component: button.dataset.stageUpdate, manifest_sha256: release.manifest_sha256 } }); toast("Verified component staged", "success"); await loadUpdates(); } catch (error) { toast(error.message, "error", error.requestId); button.disabled = false; button.textContent = "Verify & stage"; } });
    $("#approve-update")?.addEventListener("click", async () => { const release = state.updates?.state?.release; const components = $$('[data-update-component]:checked').map((input) => input.dataset.updateComponent); if (!release || !components.length || !$("#updates-maintenance")?.checked) return; const approved = await confirmAction({ title: `Install ${release.tag}?`, message: `Selected components: ${components.join(", ")}. The signed request expires after 15 minutes and the privileged executor will health-check and roll back the application on failure.`, confirmLabel: "Approve update" }); if (!approved) return; try { const response = await api("/api/v1/updates/approve", { method: "POST", body: { expected_release: release.tag, expected_manifest_sha256: release.manifest_sha256, components, maintenance_impact_accepted: true } }); const request = response?.data?.request || response?.request || {}; toast("Signed update request approved", "success"); setText("#updates-state", `Activation request ${request.request_id || "queued"} was accepted by the privileged executor.`); await loadUpdates(); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("#approve-rollback")?.addEventListener("click", async () => { const rollback = state.updates?.rollback_point; const button = $("#approve-rollback"); if (!rollback || !$("#updates-rollback-maintenance")?.checked || !button) return; const approved = await confirmAction({ title: `Restore ${rollback.previous_release}?`, message: `This queues a privileged rollback from ${rollback.release} to ${rollback.previous_release}. Management access may restart; the executor will independently verify the root-owned snapshot before restoring it.`, confirmLabel: "Approve rollback" }); if (!approved) return; button.disabled = true; try { const response = await api("/api/v1/updates/rollback", { method: "POST", body: { expected_activation_id: rollback.activation_id, expected_previous_release: rollback.previous_release, maintenance_impact_accepted: true } }); const request = response?.data?.request || response?.request || {}; state.updates.rollback_point = null; $("#updates-rollback")?.classList.add("hidden"); toast("Application rollback approved", "success"); setText("#updates-state", `Rollback request ${request.request_id || "queued"} was accepted by the privileged executor.`); } catch (error) { toast(error.message, "error", error.requestId); updateRollbackSelectionState(); } });
    document.addEventListener("click", async (event) => {
      const apiKeyButton = event.target.closest("[data-revoke-api-key]");
      if (apiKeyButton) { const approved = await confirmAction({ title: "Revoke API key?", message: "Automation using this key will immediately lose access.", confirmLabel: "Revoke key" }); if (!approved) return; try { await api(`/api/v1/api-keys/${encodeURIComponent(apiKeyButton.dataset.revokeApiKey)}`, { method: "DELETE" }); toast("API key revoked", "success"); await loadApiKeys(); } catch (error) { toast(error.message, "error", error.requestId); } return; }
      const row = event.target.closest("[data-admin-row]"); if (!row) return;
      const id = row.dataset.adminRow;
      if (event.target.closest("[data-save-admin]")) { const button = event.target.closest("[data-save-admin]"); const role = $("[data-admin-role]", row)?.value; const useRoleDefaults = role === "super_admin" || Boolean($("[data-admin-role-defaults]", row)?.checked); const permissions = $$('[data-admin-permission]:checked', row).map((input) => input.value);
        const approved = await confirmAction({
          title: "Update access for " + $("[data-admin-username]", row).textContent + "?",
          message: [adminRoleLabel(role), $("[data-admin-enabled]", row).checked ? "Enabled" : "Disabled",
            useRoleDefaults ? "Role defaults" : permissions.join(", ") || "No permissions"].join(" · "),
          confirmLabel: "Update access",
        });
        if (!approved) return;
        button.disabled = true; try { await api(`/api/v1/admins/${encodeURIComponent(id)}`, { method: "PATCH", body: { role, enabled: Boolean($("[data-admin-enabled]", row)?.checked), use_role_defaults: useRoleDefaults, permissions: useRoleDefaults ? null : permissions } }); toast("Administrator access updated", "success"); await loadAdmins(); } catch (error) { toast(error.message, "error", error.requestId); button.disabled = false; } return; }
      const passwordButton = event.target.closest("[data-reset-admin-password]"); if (passwordButton) { const form = $("#admin-password-form"); form?.reset(); if (form) form.elements.admin_id.value = id; setText("#admin-password-target", `Set a new password for ${passwordButton.dataset.adminName}. Every active session for this account will be revoked.`); $("#admin-password-error")?.classList.add("hidden"); $("#admin-password-dialog")?.showModal(); return; }
      const deleteButton = event.target.closest("[data-delete-admin]"); if (deleteButton) { const approved = await confirmAction({ title: `Delete ${deleteButton.dataset.adminName}?`, message: "The account and all of its panel sessions will be permanently removed. Audit records are retained.", confirmLabel: "Delete administrator" }); if (!approved) return; deleteButton.disabled = true; try { await api(`/api/v1/admins/${encodeURIComponent(id)}`, { method: "DELETE" }); toast("Administrator deleted", "success"); await loadAdmins(); } catch (error) { toast(error.message, "error", error.requestId); deleteButton.disabled = false; } }
    });
    document.addEventListener("change", (event) => {
      const createForm = event.target.closest("#admin-form");
      if (createForm && (event.target.matches("[name='use_role_defaults']") || event.target.matches("[name='role']"))) {
        const superAdmin = createForm.elements.role?.value === "super_admin";
        if (superAdmin) createForm.elements.use_role_defaults.checked = true;
        createForm.elements.use_role_defaults.disabled = superAdmin;
        const disabled = superAdmin || Boolean(createForm.elements.use_role_defaults?.checked);
        $$('[data-admin-create-permissions] [data-admin-permission]', createForm).forEach((input) => { input.disabled = disabled; });
        $("[data-admin-create-permissions]", createForm)?.classList.toggle("opacity-40", disabled);
        return;
      }
      const row = event.target.closest("[data-admin-row]");
      if (!row || !(event.target.matches("[data-admin-role-defaults]") || event.target.matches("[data-admin-role]"))) return;
      const superAdmin = $("[data-admin-role]", row)?.value === "super_admin";
      const defaults = $("[data-admin-role-defaults]", row);
      if (defaults && superAdmin) defaults.checked = true;
      if (defaults) defaults.disabled = superAdmin;
      const disabled = superAdmin || Boolean(defaults?.checked);
      $$('[data-admin-permission]', row).forEach((input) => { input.disabled = disabled; });
      $("[data-admin-permissions]", row)?.classList.toggle("opacity-40", disabled);
    });
    window.addEventListener("beforeunload", (event) => { if ($$('[data-settings-form]').some((form) => form.dataset.dirty === "true")) { event.preventDefault(); event.returnValue = ""; } });
    const selectSettingsHash = () => {
      const name = location.hash.slice(1);
      showSettingsTab($$("[data-settings-tab]").some(tab => tab.dataset.settingsTab === name) ? name : "general");
    };
    window.addEventListener("hashchange", selectSettingsHash);
    selectSettingsHash();
    const mcpOptions = { api: (path) => api(path, { timeoutMs: 10000 }), copyText, prepareKey: async () => {
      // Recheck grants here: general Settings may still be loading or unavailable.
      const payload = await api("/api/v1/auth/me", { timeoutMs: 10000 });
      const permissions = asArray((payload?.data || payload)?.permissions);
      const allows = (permission) => permissions.includes("*") || permissions.includes(permission);
      if (!allows("api_keys:write")) throw new ApiError("Your account needs API-key management permission to create a key.", 403);
      const form = $("#api-key-form"); form.reset();
      form.elements.name.value = "MCP diagnostics";
      const defaults = ["host:read", "vms:read", "jobs:read", "audit:read", "vms:console:read"];
      $$('input[name="scopes"]', form).forEach((input) => {
        input.disabled = !allows(input.value);
        input.closest("label")?.classList.toggle("opacity-40", input.disabled);
        input.checked = !input.disabled && defaults.includes(input.value);
      });
      const expiry = new Date(Date.now() + 7 * 86400_000);
      form.elements.expires_at.value = new Date(expiry.getTime() - expiry.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
      $("#api-key-error")?.classList.add("hidden");
      $("#api-key-dialog")?.showModal();
    } };
    const mcpFailure = (error) => {
      setText("#mcp-setup-status", error?.message || "The MCP setup script could not load. Hard-refresh this page or open API keys directly.");
      $("#mcp-create-key")?.setAttribute("disabled", "");
      const retry = $("#mcp-retry");
      if (retry) { retry.classList.remove("hidden"); retry.textContent = "Reload setup page"; retry.onclick = () => location.reload(); }
    };
    const mcpReady = window.VexaMcpSetup?.init
      ? window.VexaMcpSetup.init(mcpOptions).catch(mcpFailure)
      : Promise.resolve(mcpFailure());
    // MCP must not wait for general Settings or the host's network-security probe.
    await Promise.allSettled([mcpReady, loadSettings()]);
  }

  function initDocs() {
    $("#docs-search")?.addEventListener("input", (event) => {
      const query = event.target.value.trim().toLowerCase(); let visible = 0;
      $$('[data-doc-section]').forEach((section) => { const match = !query || section.textContent.toLowerCase().includes(query); section.classList.toggle("hidden", !match); if (match) visible += 1; });
      $("#docs-no-results")?.classList.toggle("hidden", visible > 0);
    });
    $$('[data-copy-code]').forEach((button) => button.addEventListener("click", () => { const container = button.closest("div")?.parentElement || button.parentElement; const code = $("code", container); if (code) copyText(code.textContent, "Example copied"); }));
    const anchors = $$('#docs-content section[id]');
    if ("IntersectionObserver" in window) {
      const observer = new IntersectionObserver((entries) => { const visible = entries.filter((entry) => entry.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0]; if (!visible) return; $$('nav a[href^="#"]').forEach((link) => { const active = link.hash === `#${visible.target.id}`; link.classList.toggle("bg-white/[.05]", active); link.classList.toggle("text-white", active); }); }, { rootMargin: "-20% 0px -65%", threshold: [0, .25, .5] });
      anchors.forEach((section) => observer.observe(section));
    }
  }

  function publicToken(kind) {
    const parts = location.pathname.split("/").filter(Boolean);
    return parts[0] === kind && parts[1] && parts[1] !== "session" ? decodeURIComponent(parts.slice(1).join("/")) : "";
  }

  async function exchangePublicToken(kind) {
    const token = publicToken(kind);
    if (!token) return null;
    const response = await apiFirst(["/api/public/session/exchange", "/api/public/session", "/api/public/token/exchange", "/api/public/v1/session"], { method: "POST", body: { token } });
    history.replaceState(null, "", `/${kind}/session`);
    return response?.data || response;
  }

  // Keep public forms bound to the session that opened the page. Opening
  // another customer's link in a different tab replaces both cookies.
  function publicSessionValid() {
    return !state.publicClosed && state.publicCsrf === cookie("vexa_status_csrf");
  }

  function closePublicView(error) {
    state.publicClosed = true;
    clearInterval(state.publicPoll);
    clearInterval(state.secretTimer);
    state.publicVm = null;
    document.title = "Server session · Vexa VM";
    $$("dialog[open]").forEach((dialog) => dialog.close("cancel"));
    $("#status-content")?.remove();
    $("#public-action-fields")?.replaceChildren();
    $("#public-session-state")?.classList.remove("flex");
    $("#public-session-state")?.classList.add("hidden");
    $("#status-loading")?.classList.add("hidden");
    $("#status-error")?.classList.remove("hidden");
    const expired = [401, 403, 410].includes(error?.status);
    setText("#status-error-message", expired ? "This session has ended or changed. Open the intended server link again." : error.message);
    setText("#status-error-request", error?.requestId ? `Request ${error.requestId}` : "");
    $("[data-public-retry]")?.classList.toggle("hidden", expired);
  }

  function setupPublicTabs() {
    const tabs = $$("#status-content [role='tab']");
    function activate(current) {
      for (const tab of tabs) {
        const active = tab === current;
        tab.setAttribute("aria-selected", String(active));
        tab.tabIndex = active ? 0 : -1;
        document.getElementById(tab.getAttribute("aria-controls")).classList.toggle("hidden", !active);
      }
      current.focus();
    }
    tabs.forEach((tab, index) => {
      tab.addEventListener("click", () => activate(tab));
      tab.addEventListener("keydown", (event) => {
        const next = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: tabs.length - 1 }[event.key];
        if (!Number.isInteger(next)) return;
        event.preventDefault();
        activate(tabs[(next + tabs.length) % tabs.length]);
      });
    });
  }

  function renderPublicChart() {
    const vm = state.publicVm;
    const samples = asArray(vm.metrics?.samples);
    const mode = $("#public-chart-mode").value;
    const options = { timestamps: samples.map((item) => item.sampled_at) };
    let series;
    if (mode === "network" || mode === "disk") {
      const net = mode === "network";
      series = [
        { label: net ? "Incoming" : "Read", values: samples.map((item) => net ? item.network_rx_bps : item.disk_read_bps) },
        { label: net ? "Outgoing" : "Write", values: samples.map((item) => net ? item.network_tx_bps : item.disk_write_bps) },
      ];
      options.formatY = byteRate;
      options.label = net ? "Network throughput" : "Disk throughput";
    } else {
      series = [
        { label: "CPU", values: samples.map((item) => item.cpu_pct ?? item.cpu_percent) },
        { label: "Memory", values: samples.map((item) => item.ram_pct ?? item.memory_pct ?? (100 * item.memory_used_bytes / (item.memory_total_bytes || vm.ramTotal))) },
      ];
      options.max = 100;
      options.formatY = (value) => `${Math.round(value)}%`;
      options.label = "CPU and memory usage";
    }
    renderChart($("#public-performance-chart"), series, options);
    const range = samples.length > 1 ? `${dateTime(samples[0].sampled_at)} – ${dateTime(samples.at(-1).sampled_at)}` : "";
    const freshness = vm.metrics_updated_at ? `Sampled ${relativeTime(vm.metrics_updated_at)}` : "";
    setText("#public-metrics-updated", [range, freshness, vm.historyUnavailable ? "History unavailable" : ""].filter(Boolean).join(" · "));
  }

  function publicFacts(target, rows) {
    $(target).innerHTML = rows.map(([label, value]) =>
      `<div class="flex justify-between gap-3 py-2 text-sm"><dt class="text-slate-500">${escapeHtml(label)}</dt><dd class="break-words text-right font-medium">${escapeHtml(value)}</dd></div>`
    ).join("");
  }

  function renderPublicVm(raw) {
    const vm = normalizeVm(raw);
    state.publicVm = vm;
    document.title = `${vm.name} status · Vexa VM`;
    setText("#public-vm-name", vm.name);
    const badge = $("#public-vm-state");
    if (badge) badge.outerHTML = statusBadge(vm.state).replace("<span ", '<span id="public-vm-state" ');
    setText("#public-vm-summary", [vm.osName, vm.osVersion, vm.hostname === vm.name ? "" : vm.hostname, raw.uptime_seconds ? `Uptime ${formatDuration(raw.uptime_seconds)}` : ""].filter(Boolean).join(" · "));
    setText("#public-expiry", raw.session_expires_at ? `Session expires ${dateTime(raw.session_expires_at)}` : "");
    const locked = raw.maintenance?.enabled === true;
    $("#public-maintenance-banner").classList.toggle("hidden", !locked);
    setText("#public-maintenance-reason", raw.maintenance?.reason || "Changes are temporarily unavailable.");
    const tools = raw.guest_tools || {};
    setText("#public-guest-tools-status", tools.connected ? "Guest Tools is connected. Supported changes apply immediately." : tools.enabled ? "Guest Tools is offline. Saved changes remain pending." : "Guest Tools is unavailable. Saved settings apply on the next compatible reinstall.");
    const isRunning = statusInfo(vm.state).key === "running";
    const has = (...scopes) => vm.allowedActions.includes("*") || scopes.some((scope) => vm.allowedActions.includes(scope));
    const power = has("vm:power", "power:write", "power");
    const reinstall = has("vm:reinstall", "reinstall:write", "reinstall");
    const consoleAccess = has("vm:vnc", "console:write", "vnc", "console");
    const dns = has("vm:dns", "dns:write", "dns");
    const reveal = has("vm:password:read", "password:read", "password");
    const change = has("vm:password:write", "password:write", "password");
    const recovery = has("recovery:write");
    const ssh = has("ssh:write");
    const firewallRead = has("firewall:read", "firewall:write", "vm:firewall", "firewall");
    const firewallWrite = has("firewall:write", "vm:firewall", "firewall");
    const permission = (allowed, read = false) => allowed ? (locked && !read ? "Maintenance" : "Allowed") : "Restricted";
    publicFacts("#public-permissions", [
      ["Power controls", permission(power)], ["Console", permission(consoleAccess, true)], ["DNS changes", permission(dns)],
      ["Firewall", firewallWrite ? permission(true) : firewallRead ? "Read only" : "Restricted"],
      ["View password", permission(reveal, true)], ["Change password", permission(change)],
      ["Replace SSH keys", permission(ssh)], ["Offline recovery", permission(recovery)], ["Reinstall OS", permission(reinstall)],
    ]);
    for (const button of $$("[data-public-power]")) {
      const valid = button.dataset.publicPower === "start" ? !isRunning : isRunning;
      button.classList.toggle("hidden", !power || !valid);
      button.disabled = locked || state.publicPowerBusy === true;
    }
    for (const [action, allowed] of [["reinstall", reinstall], ["recover", recovery], ["reset-password", change], ["ssh-keys", ssh]]) {
      const button = $(`[data-public-${action}]`);
      button.classList.toggle("hidden", !allowed);
      button.disabled = locked || !allowed;
    }
    $("#public-system-actions").classList.toggle("hidden", !(recovery || reinstall || (power && isRunning)));
    $("[data-public-console]").classList.toggle("hidden", !consoleAccess);
    $("#public-credential").classList.toggle("hidden", !reveal);
    $("#public-dns").readOnly = locked || !dns;
    $("#public-dns-form button").classList.toggle("hidden", !dns || locked);
    setText("#public-dns-help", locked || !dns ? "Read only for this session." : "One IPv4 or IPv6 address per line.");
    $("#public-firewall-panel").classList.toggle("hidden", !firewallRead);
    state.publicFirewallAllowed = firewallRead;
    state.publicFirewallWritable = firewallWrite && !locked;

    const sampled = raw.metrics_updated_at != null;
    setText("#public-cpu", sampled ? percent(vm.cpuPct, 1) : "—");
    setText("#public-cpu-detail", `${vm.cpu} allocated vCPU`);
    setText("#public-ram", sampled ? percent(vm.ramPct, 1) : "—");
    setText("#public-ram-detail", sampled ? `${bytes(vm.ramUsed)} of ${bytes(vm.ramTotal)}` : `${bytes(vm.ramTotal)} allocated`);
    setText("#public-network", sampled ? bitsPerSecond((vm.rxBps + vm.txBps) * 8) : "—");
    setText("#public-network-detail", sampled ? `In ${byteRate(vm.rxBps)} · Out ${byteRate(vm.txBps)}` : "No recent samples");
    setText("#public-traffic", vm.trafficBlocked ? "Blocked" : vm.trafficLimit ? percent(vm.trafficPct, 1) : "Unlimited");
    setText("#public-traffic-detail", vm.trafficLimit ? `${bytes(vm.trafficUsed)} of ${bytes(vm.trafficLimit)}` : `${bytes(vm.trafficUsed)} transferred`);
    for (const [id, value] of [["cpu", sampled ? vm.cpuPct : null], ["ram", sampled ? vm.ramPct : null], ["traffic", vm.trafficPct]]) {
      const bar = $(`#public-${id}-bar`);
      bar.parentElement.classList.toggle("hidden", value == null);
      if (value != null) setProgress(bar, value);
    }
    renderPublicChart();
    publicFacts("#public-plan", [["Operating system", vm.osName], ["vCPU", vm.cpu], ["Memory", bytes(vm.ramTotal)], ["Disk", bytes(vm.diskTotal, 0)], ["Port speed", vm.portMbps ? `${vm.portMbps} Mbit/s` : "Uncapped"], ["Traffic", vm.trafficLimit ? bytes(vm.trafficLimit) : "Unlimited"]]);
    const addresses = [["Public IPv4", vm.publicV4], ["Public IPv6", vm.publicV6], ["Private IPv4", vm.privateV4], ["Private IPv6", vm.privateV6]];
    const rows = addresses.flatMap(([type, list]) => list.map((address) => {
      const record = asArray(vm.addresses).find((item) => item.address === address);
      return `<div class="flex items-center justify-between gap-2 py-3"><div class="min-w-0">
        <p class="text-xs text-slate-500">${escapeHtml(type)}${record?.primary_for_vm ? " · Primary" : ""}</p>
        <p class="break-all font-mono text-sm">${escapeHtml(address)}${record?.prefix_length != null ? "/" + escapeHtml(record.prefix_length) : ""}</p>
        ${record?.gateway ? `<p class="break-all text-xs text-slate-500">Gateway ${escapeHtml(record.gateway)}</p>` : ""}
        </div><button type="button" class="btn-secondary shrink-0" data-copy="${escapeHtml(address)}" aria-label="Copy ${escapeHtml(address)}">Copy</button></div>`;
    })).join("");
    if (rows !== state.publicAddressRows) {
      $("#public-addresses").innerHTML = rows || '<p class="text-sm text-slate-500">No addresses assigned.</p>';
      state.publicAddressRows = rows;
    }
    const dnsForm = $("#public-dns-form");
    if (!dnsForm.dataset.dirty) fillForm(dnsForm, { dns_servers: vm.dns });
    const activity = asArray(raw.activity || raw.operations);
    $("#public-activity").innerHTML = activity.length ? activity.map((item) => `<li class="flex flex-wrap items-center gap-3 py-3 text-sm">
      <span class="min-w-0 flex-1 break-all font-medium">${escapeHtml(item.title || item.kind || item.action)}</span>
      <span class="text-xs ${item.status === "failed" ? "text-rose-300" : "text-slate-500"}">${escapeHtml(item.status)}</span>
      <time class="text-xs text-slate-500">${escapeHtml(dateTime(item.created_at))}</time>
    </li>`).join("") : '<li class="py-3 text-sm text-slate-500">No recent operations.</li>';
  }

  async function loadPublicFirewall() {
    if (!state.publicFirewallAllowed || !publicSessionValid()) return;
    const profileForm = $("#public-firewall-profile-form");
    const ruleForm = $("#public-firewall-rule-form");
    const target = $("#public-firewall-rules");
    try {
      const response = await api("/api/public/vm/firewall", { timeoutMs: 8000 });
      if (!publicSessionValid()) return;
      const { profile, rules } = response?.data || response;
      const writable = state.publicFirewallWritable;
      if (!profileForm.dataset.dirty) fillForm(profileForm, { firewall_enabled: profile.firewall_enabled, ddos_enabled: profile.ddos_enabled });
      for (const control of $$("input,button", profileForm)) control.disabled = !writable;
      $("button", profileForm).classList.toggle("hidden", !writable);
      profileForm.classList.remove("hidden");
      ruleForm.classList.toggle("hidden", !writable);
      setText("#public-firewall-permission-state", writable ? "Rules apply only while the firewall is enabled." : "Read only. Only rules created using this link are listed.");
      const rows = asArray(rules).map((rule) => {
        const ports = asArray(rule.destination_ports).map((range) => range.start === range.end ? range.start : `${range.start}-${range.end}`).join(", ");
        const actions = writable ? `<div class="flex gap-2"><button type="button" class="btn-secondary" data-public-firewall-toggle="${escapeHtml(rule.id)}" data-enabled="${Boolean(rule.enabled)}">${rule.enabled ? "Disable" : "Enable"}</button><button type="button" class="btn-danger" data-public-firewall-delete="${escapeHtml(rule.id)}">Delete</button></div>` : "";
        return `<div class="flex flex-wrap items-center justify-between gap-3 py-3"><div class="min-w-0"><p class="break-words text-sm">${escapeHtml(rule.protocol.toUpperCase())} · ${escapeHtml(ports)}</p><p class="mt-1 text-xs text-slate-500">${rule.enabled ? "Enabled" : "Off"} · ${escapeHtml(rule.description || "Port block")}</p></div>${actions}</div>`;
      }).join("");
      if (rows !== state.publicFirewallRows) {
        target.innerHTML = rows || '<p class="py-3 text-sm text-slate-500">No block rules configured.</p>';
        state.publicFirewallRows = rows;
      }
    } catch (error) {
      if (error.status === 401) throw error;
      state.publicFirewallWritable = false;
      state.publicFirewallRows = null;
      profileForm.classList.add("hidden");
      ruleForm.classList.add("hidden");
      target.replaceChildren();
      setText("#public-firewall-permission-state", "Protection settings are unavailable. Refresh to retry.");
    }
  }

  function formatDuration(seconds) {
    const value = Math.max(0, finite(seconds)); const days = Math.floor(value / 86400); const hours = Math.floor((value % 86400) / 3600); const minutes = Math.floor((value % 3600) / 60);
    return `${days ? `${days}d ` : ""}${hours ? `${hours}h ` : ""}${minutes}m`.trim();
  }

  async function loadPublicVm() {
    if (state.publicVmLoading || state.publicClosed) return;
    state.publicVmLoading = true;
    const button = $("[data-refresh-public]");
    button.disabled = true;
    try {
      if (!publicSessionValid()) throw new ApiError("Session changed", 401);
      const [vmResult, metricsResult] = await Promise.allSettled([
        apiFirst(["/api/public/vm", "/api/public/v1/vm"], { timeoutMs: 8000 }),
        apiFirst(["/api/public/vm/metrics?range=24h", "/api/public/v1/vm/metrics?range=24h"], { timeoutMs: 8000 }),
      ]);
      if (vmResult.status === "rejected") throw vmResult.reason;
      const payload = vmResult.value;
      const vm = payload?.data || payload?.vm || payload;
      if (!publicSessionValid() || (state.publicVm && vm.id !== state.publicVm.id)) throw new ApiError("Session changed", 401);
      const metricPayload = metricsResult.status === "fulfilled" ? (metricsResult.value?.data || metricsResult.value) : {};
      const metricItems = asArray(metricPayload.items || metricPayload.samples || vm.metric_samples);
      const latest = metricItems.at(-1) || metricPayload.metrics || vm.metrics || metricPayload;
      renderPublicVm({ ...vm, metrics: { ...latest, samples: metricItems }, metrics_updated_at: latest.sampled_at || metricPayload.sampled_at, historyUnavailable: metricsResult.status === "rejected" });
      await loadPublicFirewall();
      if (!publicSessionValid()) throw new ApiError("Session changed", 401);
      $("#status-loading").classList.add("hidden");
      $("#public-refresh-error").classList.add("hidden");
      $("#status-content").classList.remove("hidden");
    } catch (error) {
      if (!state.publicVm || [401, 403, 410].includes(error.status)) {
        closePublicView(error);
      } else {
        setText("#public-refresh-error", "Could not refresh. The last known state is shown. Check the connection before making changes.");
        $("#public-refresh-error").classList.remove("hidden");
      }
    } finally {
      state.publicVmLoading = false;
      button.disabled = false;
    }
  }

  async function publicPower(action) {
    if (state.publicPowerBusy) return;
    const impact = ["hard-stop", "reset"].includes(action);
    const label = { start: "Start", shutdown: "Shut down", reboot: "Reboot", reset: "Hard reboot", "hard-stop": "Force stop" }[action];
    if (action !== "start" && !await confirmAction({
      title: `${label} ${state.publicVm.name}?`,
      message: impact ? "Power is interrupted immediately. Unsaved work may be lost." : "The operating system receives a graceful power request. Active connections may close.",
      confirmLabel: label, danger: impact,
    })) return;
    if (!publicSessionValid()) return;
    const apiAction = action === "hard-stop" ? "force-off" : action;
    state.publicPowerBusy = true;
    const buttons = $$("[data-public-power]");
    buttons.forEach((button) => { button.disabled = true; });
    try {
      const response = await apiFirst([`/api/public/actions/${encodeURIComponent(apiAction)}`, `/api/public/vm/actions/${encodeURIComponent(apiAction)}`, "/api/public/v1/power"], { method: "POST", body: { action: apiAction } });
      showPublicOperation(response);
      await followPublicOperation(response);
    } catch (error) {
      toast(error.message, "error", error.requestId);
    } finally {
      state.publicPowerBusy = false;
      buttons.forEach((button) => { button.disabled = !!state.publicVm?.maintenance?.enabled; });
      await loadPublicVm();
    }
  }

  function showPublicOperation(payload) {
    const operation = payload?.data?.operation || payload?.operation || payload;
    const progress = operation.progress ?? operation.progress_percent;
    $("#public-operation")?.classList.remove("hidden");
    setText("#public-operation-title", operation.title || operation.kind || "Operation");
    setText("#public-operation-message", operation.message || operation.status || "Accepted");
    setText("#public-operation-percent", progress == null ? "" : `${Math.round(clamp(progress))}%`);
    setProgress("#public-operation-bar", progress ?? 0);
  }

  async function followPublicOperation(payload) {
    const directOperation = payload?.id && (payload?.status || payload?.kind) ? payload : null;
    const operation = payload?.data?.operation || payload?.operation || directOperation;
    if (!operation?.id) return;
    if (["succeeded", "failed", "cancelled"].includes(operation.status)) {
      const terminalError = operationTerminalError(operation);
      if (terminalError) throw terminalError;
      return;
    }
    for (let attempt = 0; attempt < 120; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1500));
      try {
        const result = await apiFirst([`/api/public/jobs/${encodeURIComponent(operation.id)}`, `/api/public/v1/operations/${encodeURIComponent(operation.id)}`]);
        const current = result?.data || result?.operation || result;
        showPublicOperation(current);
        if (["succeeded", "failed", "cancelled"].includes(current.status)) {
          const terminalError = operationTerminalError(current);
          if (terminalError) throw terminalError;
          return;
        }
      } catch (error) {
        if (![404, 405].includes(error.status)) throw error;
        throw new ApiError(
          "Operation status is no longer available. Refresh the status page before retrying the action.",
          error.status,
          "operation_status_unavailable",
          error.requestId,
        );
      }
    }
    throw new ApiError("The operation is still running. Refresh the status page to check its progress.", 408, "operation_timeout");
  }

  function openPublicAction(mode) {
    const dialog = $("#public-action-dialog"); const form = $("#public-action-form"); const fields = $("#public-action-fields"); if (!dialog || !form || !fields) return; form.dataset.action = mode;
    if (mode === "password") { setText("#public-action-title", "Change server password"); setText("#public-action-description", state.publicVm?.guest_tools?.connected ? "Vexa Guest Tools will apply the encrypted password inside the running server." : "The encrypted password is saved now and will apply on the next compatible reinstall if Guest Tools is unavailable."); fields.innerHTML = `<label><span class="label">New password</span><input name="password" type="password" minlength="12" class="field" autocomplete="new-password" required></label>`; }
    else if (mode === "reinstall") { setText("#public-action-title", `Reinstall ${state.publicVm?.name || "server"}`); setText("#public-action-description", "This permanently replaces the system disk. Your resource limits and IP assignments stay unchanged."); fields.innerHTML = `<div class="space-y-4"><label><span class="label">Operating system</span><select name="image_id" class="field" required><option value="">Select an image…</option></select></label><label data-reinstall-password><span class="label">New administrator password</span><input name="password" type="password" minlength="12" class="field" autocomplete="new-password" required></label><div class="hidden rounded-xl border border-amber-300/20 bg-amber-300/[.07] p-4 text-sm leading-6 text-amber-100" data-manual-password-notice>Manual installers set credentials interactively through VNC. The old stored password is removed only after the reinstall succeeds.</div><label><span class="label">Type ${escapeHtml(state.publicVm?.name || "server")} to confirm</span><input name="confirmation" class="field" required autocomplete="off"></label></div>`; const select = $("select[name='image_id']", fields); select?.addEventListener("change", () => updateReinstallPasswordMode(select, fields, true)); loadPublicImages(select).then(() => updateReinstallPasswordMode(select, fields, true)); }
    else if (mode === "ssh") { setText("#public-action-title", "Replace SSH keys"); setText("#public-action-description", state.publicVm?.guest_tools?.connected ? "This replaces all managed keys immediately. Enter one public key per line. An empty list removes all managed keys." : "This replaces all managed keys when Guest Tools reconnects or on the next compatible reinstall. Enter one public key per line. An empty list removes all managed keys."); fields.innerHTML = `<label><span class="label">SSH public keys</span><textarea name="ssh_keys" class="field min-h-40 resize-y font-mono text-xs"></textarea></label><label class="mt-3 flex items-start gap-2 text-sm"><input type="checkbox" required>I understand this replaces all managed SSH keys.</label>`; }
    const submit = $("button[type=submit]", form);
    submit.textContent = { ssh: "Replace keys", reinstall: "Reinstall OS", password: "Change password" }[mode];
    submit.className = mode === "password" ? "btn-primary" : "btn-danger";
    $("#public-action-error")?.classList.add("hidden");
    dialog.showModal();
  }

  async function loadPublicImages(select) {
    try { const images = listPayload(await apiFirst(["/api/public/isos", "/api/public/images", "/api/public/v1/images"])).items.map(normalizeImage).filter(isReadyImage); if (select) select.insertAdjacentHTML("beforeend", images.map((image) => `<option value="${escapeHtml(image.id || image.slug)}" data-install-mode="${escapeHtml(imageMode(image))}" data-os-family="${escapeHtml(image.os_family || "")}">${escapeHtml(imageLabel(image))} · ${escapeHtml(imageMode(image))}</option>`).join("")); } catch (error) { toast(error.message, "error", error.requestId); }
  }

  async function initPublicStatus() {
    $("[data-public-retry]").addEventListener("click", () => location.reload());
    try {
      await exchangePublicToken("status");
      state.publicCsrf = cookie("vexa_status_csrf");
      await loadPublicVm();
      if (state.publicClosed) return;
      $("#public-session-state")?.classList.remove("hidden");
      $("#public-session-state")?.classList.add("flex");
    } catch (error) { closePublicView(error); return; }
    setupPublicTabs();
    // Stop stale controls before the browser sends another tab's CSRF cookie.
    for (const eventName of ["click", "submit"]) {
      document.addEventListener(eventName, (event) => {
        if (state.publicClosed || publicSessionValid()) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        closePublicView(new ApiError("Session changed", 401));
      }, true);
    }
    $("#public-chart-mode").addEventListener("change", renderPublicChart);
    $("#public-addresses").addEventListener("click", (event) => {
      const button = event.target.closest("[data-copy]");
      if (button) copyText(button.dataset.copy, "Address copied");
    });
    $$("[data-public-power]").forEach((button) => button.addEventListener("click", () => publicPower(button.dataset.publicPower)));
    $("[data-public-console]").addEventListener("click", async () => {
      // Create the browsing context while the gesture is still active on iOS.
      const tab = window.open("about:blank", "_blank");
      if (tab) tab.opener = null;
      try {
        const response = await apiFirst(["/api/public/vnc-token", "/api/public/vm/vnc-token", "/api/public/v1/vnc-link"], { method: "POST", body: {} });
        const url = new URL(response?.data?.url || response?.url || "", location.origin);
        if (url.origin !== location.origin || !url.pathname.startsWith("/vnc/") || !publicSessionValid()) throw new ApiError("A valid console link was not returned.");
        if (tab) tab.location.replace(url.href);
        else location.assign(url.href);
      } catch (error) { tab?.close(); toast(error.message, "error", error.requestId); }
    });
    // Periodic metric updates must never discard edits before a successful save.
    for (const form of $$("#public-dns-form, #public-firewall-profile-form")) {
      form.addEventListener("input", () => { form.dataset.dirty = "true"; });
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const dns = form.id === "public-dns-form";
        const values = formObject(form);
        const body = dns ? { dns_servers: splitLines(values.dns_servers) } : { firewall_enabled: Boolean(values.firewall_enabled), ddos_enabled: Boolean(values.ddos_enabled) };
        const message = dns ? `Use ${body.dns_servers.join(", ")} for ${state.publicVm.name}?` :
          `Firewall ${body.firewall_enabled ? "on" : "off"} · Flood protection ${body.ddos_enabled ? "on" : "off"}. This can change network access immediately.`;
        if (!await confirmAction({ title: dns ? "Change DNS resolvers?" : "Change network protection?", message, confirmLabel: "Apply changes", danger: false }) || !publicSessionValid()) return;
        const submit = $("button", form);
        submit.disabled = true;
        try {
          const response = await api(dns ? "/api/public/vm/dns" : "/api/public/vm/firewall", { method: "PUT", body });
          if (JSON.stringify(formObject(form)) === JSON.stringify(values)) delete form.dataset.dirty;
          toast(dns ? guestApplyMessage(response, "DNS configuration saved") : "Network protection updated", dns ? guestApplyKind(response) : "success");
          await loadPublicVm();
        } catch (error) { toast(error.message, "error", error.requestId); }
        finally { submit.disabled = !dns && !state.publicFirewallWritable; }
      });
    }

    $("#public-firewall-rule-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; const values = formObject(form); try { await api("/api/public/vm/firewall/rules", { method: "POST", body: { priority: 1000, direction: "ingress", action: "drop", protocol: values.protocol, source_cidr: null, destination_cidr: null, source_ports: [], destination_ports: parsePortRanges(values.destination_ports), log: false, enabled: Boolean(values.enabled), description: "Customer port block" } }); form.reset(); toast("Port rule created", "success"); await loadPublicFirewall(); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("[data-public-reveal-secret]")?.addEventListener("click", async () => { try { const response = await apiFirst(["/api/public/password", "/api/public/vm/password", "/api/public/v1/password"]); const secret = response?.data?.password || response?.password; if (!publicSessionValid()) return; if (!secret) throw new ApiError("No default password is available."); revealSecret($("#public-secret"), $("#public-secret-timer"), secret); } catch (error) { toast(error.message, "error", error.requestId); } });
    $("[data-public-reset-password]")?.addEventListener("click", () => openPublicAction("password")); $("[data-public-reinstall]")?.addEventListener("click", () => openPublicAction("reinstall")); $("[data-public-ssh-keys]")?.addEventListener("click", () => openPublicAction("ssh"));
    $("[data-close-public-action]")?.addEventListener("click", () => $("#public-action-dialog")?.close());
    $("#public-action-dialog").addEventListener("close", () => $("#public-action-fields").replaceChildren());
    $("#public-action-form")?.addEventListener("submit", async (event) => { event.preventDefault(); const form = event.currentTarget; const values = formObject(form); const mode = form.dataset.action; const submit = $("button[type=submit]", form); if (submit.disabled) return; submit.disabled = true; const errorBox = $("#public-action-error"); errorBox?.classList.add("hidden"); try { let response; if (mode === "password") response = await apiFirst(["/api/public/password", "/api/public/vm/password", "/api/public/v1/password"], { method: "PUT", body: { password: values.password } }); else if (mode === "reinstall") { if (values.confirmation !== state.publicVm.name) throw new ApiError("The server name does not match."); const password = String(values.password || "").trim(); response = await apiFirst(["/api/public/reinstall", "/api/public/vm/reinstall", "/api/public/v1/reinstall"], { method: "POST", headers: { "Idempotency-Key": randomUuid() }, body: { image_id: values.image_id, ...(password ? { password } : {}) } }); } else response = await apiFirst(["/api/public/ssh-keys", "/api/public/vm/ssh-keys", "/api/public/v1/ssh-keys"], { method: "PUT", body: { ssh_keys: splitLines(values.ssh_keys) } }); form.reset(); $("#public-action-dialog")?.close(); toast(mode === "reinstall" ? "Reinstall started" : guestApplyMessage(response, mode === "ssh" ? "SSH keys saved" : "Credential updated"), mode === "reinstall" ? "success" : guestApplyKind(response)); if (response?.operation || response?.data?.operation) { showPublicOperation(response); await followPublicOperation(response); } await loadPublicVm(); } catch (error) { if (!$("#public-action-dialog").open) toast(error.message, "error", error.requestId); else if (errorBox) { errorBox.textContent = `${error.message}${error.requestId ? ` · Request ${error.requestId}` : ""}`; errorBox.classList.remove("hidden"); } } finally { submit.disabled = false; } });
    $("[data-refresh-public]")?.addEventListener("click", loadPublicVm);
    document.addEventListener("click", async (event) => { const toggle = event.target.closest("[data-public-firewall-toggle]"); const remove = event.target.closest("[data-public-firewall-delete]"); if (!toggle && !remove) return; if (!state.publicFirewallWritable) return; const ruleId = toggle?.dataset.publicFirewallToggle || remove?.dataset.publicFirewallDelete; if (remove) { const approved = await confirmAction({ title: "Delete port block?", message: "Traffic to this port will no longer be blocked by this rule.", confirmLabel: "Delete rule" }); if (!approved) return; } try { if (!publicSessionValid()) return; if (toggle) await api(`/api/public/vm/firewall/rules/${encodeURIComponent(ruleId)}`, { method: "PATCH", body: { enabled: toggle.dataset.enabled !== "true" } }); else await api(`/api/public/vm/firewall/rules/${encodeURIComponent(ruleId)}`, { method: "DELETE" }); toast(toggle ? "Firewall rule updated" : "Firewall rule deleted", "success"); await loadPublicFirewall(); } catch (error) { toast(error.message, "error", error.requestId); } });
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) loadPublicVm();
      else {
        clearInterval(state.secretTimer);
        setText("#public-secret", "••••••••••••");
        $("#public-secret-timer")?.classList.add("hidden");
      }
    });
    state.publicPoll = window.setInterval(() => { if (!document.hidden) loadPublicVm(); }, 10000);
  }

  async function initVnc() {
    const controls = window.VexaConsole;
    if (!controls) {
      setText("#vnc-status", "Unavailable");
      setText("#vnc-overlay-title", "Console controls unavailable");
      setText("#vnc-overlay-message", "Reload the page to retry loading the console assets.");
      return;
    }
    let session;
    try {
      session = await exchangePublicToken("vnc");
      if (!session?.websocket_url && !session?.ws_url) {
        const info = await apiFirst(["/api/public/vnc-session", "/api/public/vnc", "/api/public/v1/vnc"], { timeoutMs: 15000 });
        session = info?.data || info;
      }
    } catch (error) {
      const reason = [401, 403, 410].includes(error.status) ? "This console link expired or was revoked. Request a new link from the server page." : error.message;
      controls.overlay("Unavailable", "Console link unavailable", reason, false, error.requestId);
      return;
    }
    let RFB;
    try { RFB = (await import("/static/vendor/novnc/core/rfb.js")).default; }
    catch {
      controls.overlay("Unavailable", "Console client is missing", "The self-hosted noVNC client could not be loaded. Ask the administrator to rebuild static assets.");
      return;
    }
    try { controls.start(session, RFB); }
    catch {
      controls.overlay("Unavailable", "Console could not start", "Check the session expiry and same-origin WebSocket endpoint.", false, session?.request_id);
    }
  }

  function initError() {
    const params = new URLSearchParams(location.search); const code = params.get("code"); const requestId = params.get("request_id");
    if (code) setText("#error-code", code.replaceAll("_", " ")); if (params.get("message")) setText("#error-message", params.get("message")); if (requestId) setText("#error-request-id", `Request ${requestId}`);
    $("[data-error-back]")?.addEventListener("click", () => history.back());
  }

  if (typeof window !== "undefined") window.VexaPanel = Object.freeze({ api, escapeHtml, dateTime, confirmAction, toast, imageLogo });

  const initializers = {
    login: initLogin,
    overall: initOverall,
    vms: initVms,
    "vm-create": initVmCreate,
    "vm-detail": initVmDetail,
    network: initNetwork,
    isos: initImages,
    settings: initSettings,
    logs: initLogs,
    docs: initDocs,
    "public-status": initPublicStatus,
    "public-vnc": initVnc,
    error: initError,
  };

  document.addEventListener("DOMContentLoaded", async () => {
    initGlobalUi();
    try { await initializers[page]?.(); }
    catch (error) { console.error(error); toast(error?.message || "The page could not be initialized.", "error", error?.requestId); }
  });
})();
