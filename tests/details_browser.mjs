import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const read = path => readFileSync(path, "utf8");
const blocks = /{% block (\w+) %}([\s\S]*?){% endblock \1 %}/g;
const detail = Object.fromEntries(Array.from(read("templates/vm_detail.html").matchAll(blocks), ([, name, body]) => [name, body]));
const html = read("templates/base.html").replace(blocks, (_, key, value) => detail[key] ?? value)
  .replaceAll("{{ asset_version }}", "test");
const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 970 }, colorScheme: "light" });
  page.setDefaultTimeout(5000);
  const errors = [];
  const patches = [];
  const samples = [];
  const assigned = [];
  const vm = {
    id: "test-1", name: "worker-01", hostname: "node01", os_family: "debian", libvirt_uuid: "test-uuid",
    state: "running", vcpus: 2, cpu: 2, ram_mb: 2048, disk_gb: 20, firmware: "uefi", machine_type: "q35",
    public_ipv4: ["192.0.2.10"], traffic_limit_bytes: 2_000_000_001, traffic_used_bytes: 1_000_000_000,
    network_limit_mbps: null, guest_tools: { enabled: true, connected: true },
  };
  page.on("pageerror", error => errors.push(error.stack || error.message || String(error)));
  await page.route("**/*", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (/^\/static\/(js|images|css)\/[\w.-]+$/.test(path) && existsSync(path.slice(1))) {
      return route.fulfill({ path: path.slice(1) });
    }
    if (path === "/vms/test-1") return route.fulfill({ contentType: "text/html", body: html });
    if (path === "/api/v1/vms/test-1") {
      if (request.method() === "PATCH") {
        patches.push(request.postDataJSON());
        Object.assign(vm, patches.at(-1));
      }
      return route.fulfill({ json: { vm } });
    }
    if (path.endsWith("/annotations")) return route.fulfill({json: {vm_id:vm.id, tags:[], notes:"", revision:0, can_edit:true}});
    if (path.endsWith("/metrics")) {
      samples.push(url.searchParams.get("range"));
      return route.fulfill({ json: { items: [0, 1].map(i => ({
        cpu_percent: 26 + i, memory_total_bytes: 2048 * 1024 ** 2, memory_used_bytes: 1024 ** 3,
        sampled_at: 1800000000 + i * 30, disk_read_bps: 1234, disk_write_bps: 330,
        network_rx_bps: 456, network_tx_bps: 321,
      })) } });
    }
    if (path.endsWith("/network-security")) return route.fulfill({ json: { profile: { firewall_enabled: true, ddos_enabled: false }, rules: [] } });
    if (path.endsWith("/snapshots")) return route.fulfill({ json: { items: [
      { id: "snapshot-1", name: "snapshot-1", description: "<img src=x>", created_at: 1800000000, state: "ready" },
    ] } });
    if (path.endsWith("/addresses")) return route.fulfill({ json: { items: [{ address: "192.0.2.11", status: "free" }] } });
    if (path.includes("/addresses/") && request.method() === "PATCH") {
      assigned.push(path);
      return route.fulfill({ status: 409, json: { message: "Cannot assign" } });
    }
    if (path.endsWith("/audit")) return route.fulfill({ status: 403, json: { message: "No audit access" } });
    return route.fulfill({ json: { items: [] } });
  });
  await page.goto("http://panel.test/vms/test-1");
  await page.locator("#vm-performance-chart svg").waitFor();
  assert.equal(await page.textContent("#vm-title"), vm.name, await page.textContent("#vm-detail-error"));
  await page.selectOption("#vm-metrics-group", "disk");
  await page.selectOption("#vm-metrics-range", "7d");
  await page.waitForFunction(() => !document.querySelector("#refresh-vm-metrics").disabled);
  assert.equal(samples.at(-1), "7d");
  assert.match(await page.textContent("#vm-performance-chart"), /Write/);
  await page.locator("[data-vm-tab=overview]").press("ArrowRight");
  assert.equal(await page.getAttribute("[data-vm-tab=resources]", "aria-selected"), "true");
  await page.fill('#vm-resource-form [name=hostname]', "node02");
  await page.click('#vm-resource-form [type=submit]');
  assert.match(await page.textContent("#confirm-message"), /node01.*node02/);
  await page.keyboard.press("Escape");
  assert.equal(patches.length, 0);
  await page.click('#vm-resource-form [type=submit]');
  await Promise.all([page.waitForResponse(r => r.url().includes("/metrics")), page.click("#confirm-submit")]);
  assert.deepEqual(patches, [{ hostname: "node02" }], "Unchanged capacity, fractional allowance and uncapped port speed must be omitted");
  await page.click("[data-vm-tab=backups]");
  assert.equal(await page.locator("#vm-snapshot-list img").count(), 0);
  await page.click("[data-snapshot-revert]");
  assert.match(await page.textContent("#confirm-title"), /snapshot-1/);
  await page.keyboard.press("Escape");
  await page.click("[data-vm-tab=network]");
  await page.selectOption("#vm-ip-addresses", ["192.0.2.11"]);
  await page.click("#vm-network-form button");
  await Promise.all([page.waitForResponse(r => r.url().includes("/addresses/192.")), page.click("#confirm-submit")]);
  await page.waitForFunction(() => !document.querySelector("#vm-network-form button").disabled);
  assert.deepEqual(assigned, ["/api/v1/network/addresses/192.0.2.11"], "Failure to add an address must not release existing ones");
  await page.click("[data-vm-tab=audit]");
  assert.match(await page.textContent("#vm-audit-list"), /No audit access/);
  await page.locator("#toast-region button").evaluateAll(items => items.forEach(item => item.click()));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => document.documentElement.dataset.theme = "dark");
  for (const key of ["overview", "resources", "storage", "network", "security", "backups", "access", "audit"]) {
    await page.click("[data-vm-tab=" + key + "]");
    assert.ok(await page.locator("[data-vm-tab=" + key + "]").evaluate(tab =>
      tab.scrollWidth <= tab.clientWidth + 1), "Clipped VM navigation label " + key);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "Overflow on mobile tab " + key);
  }
  assert.deepEqual(errors, []);
  console.log("VM detail chart ranges, keyboard tabs, scoped updates, rollback guard and mobile layout passed");
} finally {
  await browser.close();
}
