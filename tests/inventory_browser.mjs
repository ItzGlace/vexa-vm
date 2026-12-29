import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

// These pages only use Tera's inheritance blocks and asset_version.
function documentFor(name) {
  const block = /{% block (\w+) %}([\s\S]*?){% endblock \1 %}/g;
  const page = readFileSync(`templates/${name}.html`, "utf8");
  const overrides = new Map(Array.from(page.matchAll(block), match => [match[1], match[2]]));
  return readFileSync("templates/base.html", "utf8")
    .replace(block, (_, key, fallback) => overrides.get(key) ?? fallback)
    .replaceAll("{{ asset_version }}", "test");
}

const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });

try {
  const page = await browser.newPage({ viewport: { width: 1366, height: 880 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  const now = Math.floor(Date.now() / 1000);
  const GiB = 1024 ** 3;
  const samples = Array.from({ length: 90 }, (_, i) => ({
    sampled_at: now - (89 - i) * 60, cpu_percent: 25 + Math.sin(i / 7) * 15 + i % 11,
    memory_total_bytes: 32 * GiB, memory_used_bytes: (18 + Math.sin(i / 3)) * GiB,
    network_rx_bps: 800 * i, network_tx_bps: 600 * i,
    disk_read_bps: 120 * i, disk_write_bps: 10 * i,
  }));
  const host = { hostname: "kvm-01", cpu_threads: 16, cpu_cores: 8, allocated_vcpus: 12,
    allocated_ram_bytes: 14 * GiB, primary_ip: "192.0.2.10", kernel_version: "6.8",
    ip_capacity: { used: 8, total: 16 }, services: [{ name: "Hypervisor", healthy: true }, { name: "KVM device", healthy: false }] };
  const metrics = { samples, sampled_at: now, cpu: { usage_pct: 31 }, memory: { used_bytes: 18 * GiB, total_bytes: 32 * GiB },
    storage: { used_bytes: 120 * GiB, total_bytes: 512 * GiB }, network: { rx_bps: 46291, tx_bps: 9327 } };
  const guests = Array.from({ length: 27 }, (_, i) => ({
    id: String(i + 1), name: `guest-${i + 1}`, hostname: `app-${i}.example`, os_family: "Debian",
    state: i % 3 ? "running" : "stopped", libvirt_uuid: `uuid-${i}`, public_ipv4: [`192.0.2.${i + 1}`],
    cpu: i % 4 + 1, disk_gb: 40, ram_mb: 2048, disk_format: "qcow2", metrics: samples.at(-1),
    traffic_used_bytes: 42 * GiB, traffic_limit_bytes: i % 2 ? 200 * GiB : null,
  }));
  const calls = [];
  const cursors = [];
  let metricsFailed = false;
  await page.route("**/*", async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== "https://mock.invalid") return route.abort();
    const path = url.pathname;
    if (["/overall", "/vms", "/logs"].includes(path)) {
      return route.fulfill({ contentType: "text/html", body: documentFor(path.slice(1)) });
    }
    if (/^\/static\/[\w.-]+\/[\w.-]+$/.test(path)) {
      return route.fulfill({ path: path === "/static/css/app.css" && process.env.INVENTORY_CSS ? process.env.INVENTORY_CSS : path.slice(1) });
    }
    const reply = (json, status = 200) => route.fulfill({ json, status });
    if (path === "/api/v1/alerts") return reply({ alerts: [], active_count: 0 });
    if (path === "/api/v1/host") return reply({ host });
    if (path === "/api/v1/host/metrics") return metricsFailed ? reply({ error: { message: "Collector offline" } }, 503) : reply({ metrics });
    if (path === "/api/v1/vms") return reply({ items: guests });
    if (path === "/api/v1/vm-tags") return reply({ tags: { 1: ["canary"], 2: ["canary", "blue"] } });
    if (path === "/api/v1/audit") {
      cursors.push(url.searchParams.get("before_id"));
      const start = url.searchParams.has("before_id") ? 100 : 200;
      return reply({ items: Array.from({ length: start === 200 ? 100 : 1 }, (_, i) => ({
        id: start - i, occurred_at: now - i * 30, action: i % 2 ? "vm.create" : "vm.power",
        success: start === 200, actor_type: "admin", resource_id: String(i + 1),
      })) });
    }
    if (path.includes("/actions/") || request.method() === "DELETE") {
      calls.push({ path, key: request.headers()["idempotency-key"] });
      if (path.includes("/2/")) return reply({ error: { message: "Maintenance in progress" } }, 409);
      return reply({ operation: { id: "job-1", status: "succeeded" } });
    }
    return reply({ items: [] });
  });

  async function checkWidth() {
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "page must fit the viewport");
  }
  async function capture(name) {
    if (process.env.INVENTORY_CAPTURES) await page.screenshot({ animations: "disabled", path: `${process.env.INVENTORY_CAPTURES}/${name}.png` });
  }
  await page.goto("https://mock.invalid/vms");
  const rows = page.locator("[data-vm-row]");
  await rows.first().waitFor();
  await checkWidth();
  await capture("inventory");
  const nav = page.getByRole("button", {name:"Refresh", exact:true});
  await page.setViewportSize({ width: 1024, height: 780 });
  await checkWidth();
  assert(await nav.isVisible());
  await page.setViewportSize({ width: 1366, height: 880 });
  assert.equal(await rows.count(), 25);
  assert.match(await rows.first().innerText(), /Unlimited/);
  await page.click("[data-next-vms]");
  assert.equal(await rows.count(), 2);
  await page.click("[data-prev-vms]");
  await page.click('[data-vm-sort="name"]');
  assert.match(await rows.first().innerText(), /guest-27/);
  await page.fill("#vm-search", "canary");
  assert.equal(await rows.count(), 2);
  await page.check("#select-all-vms");
  await page.setViewportSize({ width: 375, height: 812 });
  await checkWidth();
  await capture("inventory-mobile");
  assert.equal(await page.textContent("#bulk-count"), "2");
  await page.click('[data-bulk-action="delete"]');
  assert(await page.isDisabled("#bulk-submit"));
  await page.fill("#bulk-phrase", "delete 2");
  await page.keyboard.press("Escape");
  await page.click('[data-bulk-action="start"]');
  await page.keyboard.press("Escape");
  assert.equal(calls.length, 0);
  await page.click('[data-bulk-action="start"]');
  await page.click("#bulk-submit");
  await page.locator("#bulk-summary", { hasText: "2 of 2 processed · 1 failed" }).waitFor();
  assert.match(await page.innerText("#bulk-failures"), /guest-2 · Maintenance in progress/);
  assert.deepEqual(calls.map(item => item.path).sort(), ["/api/v1/vms/1/actions/start", "/api/v1/vms/2/actions/start"]);
  assert(calls.every(item => item.key) && new Set(calls.map(item => item.key)).size === 2);

  await page.goto("https://mock.invalid/overall");
  const chart = page.locator("#performance-chart [role=slider]");
  await chart.waitFor();
  await checkWidth();
  await capture("overview-mobile");
  await chart.press("Home");
  assert.equal(await chart.getAttribute("aria-valuenow"), "1");
  await chart.press("ArrowRight");
  assert.equal(await chart.getAttribute("aria-valuenow"), "2");
  await page.setViewportSize({ width: 1366, height: 880 });
  await page.waitForFunction(() => document.querySelector("#performance-chart svg").viewBox.baseVal.width > 400);
  await capture("overview");
  await page.selectOption("#performance-series", "network");
  assert.match(await chart.getAttribute("aria-valuetext"), /Receive.*Transmit/);
  await page.click("[data-theme-toggle]");
  await capture("overview-dark");
  metricsFailed = true;
  await page.click("[data-overview-refresh]");
  await page.locator("#overview-alerts", { hasText: "Collector offline" }).waitFor();
  assert.equal(await page.textContent("#metric-network"), "—");

  await page.goto("https://mock.invalid/logs");
  await page.locator("#audit-count", { hasText: "100 loaded" }).waitFor();
  await page.selectOption("#log-result", "failure");
  await page.click("#audit-filters [type=submit]");
  await page.locator("#audit-count", { hasText: "0 matching" }).waitFor();
  await page.click("[data-load-more-audit]");
  await page.locator("#audit-count", { hasText: "1 matching" }).waitFor();
  assert.equal(cursors.at(-1), "101");
  assert.equal(await page.locator("#audit-log-body tr:visible").count(), 1);
  assert.deepEqual(errors, []);
  console.log("Inventory pagination, responsive selection, bulk jobs, chart navigation and audit cursors passed");
} finally {
  await browser.close();
}
