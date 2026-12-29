import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const read = (file) => readFileSync(file, "utf8");
const content = read("templates/status.html").split("{% block content %}")[1].split("{% endblock content %}")[0];
const html = read("templates/public_base.html")
  .replace("{% block content %}{% endblock content %}", content)
  .replace(/{% block page_id %}.*?{% endblock page_id %}/, "public-status")
  .replace(/{% .*? %}/g, "")
  .replaceAll("{{ asset_version }}", "test");
const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 375, height: 812 } });
  page.setDefaultTimeout(6000);
  const errors = [];
  const writes = [];
  page.on("pageerror", error => errors.push(error.message));
  const vm = {
    id: "fixture", name: "web-01", state: "running", os_family: "debian",
    vcpus: 2, ram_mb: 2048, disk_gb: 40, traffic_limit_bytes: null,
    allowed_actions: ["vm:read"], dns_servers: [{ address: "192.0.2.1" }],
    addresses: [{ address: "2001:db8::1", family: "ipv6", scope: "public", prefix_length: 64, gateway: "2001:db8::a" }],
  };
  const items = [];
  await page.route("**/*", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (request.method() !== "GET") writes.push(request);
    if (/^\/static\/(js|images|css)\/[\w.-]+$/.test(path)) return route.fulfill({ path: path.slice(1) });
    if (path === "/status/session") return route.fulfill({ contentType: "text/html", body: html });
    if (path === "/api/public/vm") return route.fulfill({ json: { vm } });
    if (path === "/api/public/vm/dns") {
      vm.dns_servers = request.postDataJSON().dns_servers.map(address => ({ address }));
      return route.fulfill({ json: { updated: true } });
    }
    if (path === "/api/public/vm/metrics") return route.fulfill({ json: { items } });
    if (path === "/api/public/vm/firewall") return route.fulfill({ json: { profile: {}, rules: [] } });
    return route.fulfill({ json: {} });
  });
  const setSession = (value) => page.context().addCookies([{ name: "vexa_status_csrf", value, url: "https://portal.test" }]);
  await setSession("first-session");
  await page.goto("https://portal.test/status/session");
  await page.waitForSelector("#status-content:visible");
  assert.equal(await page.textContent("#public-cpu"), "—");
  assert.equal(await page.textContent("#public-traffic"), "Unlimited");
  assert.equal(await page.isVisible("[data-public-console]"), false);
  await page.focus("#public-tab-1");
  await page.keyboard.press("ArrowRight");
  assert.equal(await page.getAttribute("#public-tab-2", "aria-selected"), "true");
  assert.equal(await page.isEditable("#public-dns"), false);
  assert.match(await page.textContent("#public-addresses"), /2001:db8::1\/64/);
  await page.click("#public-tab-3");
  assert.equal(await page.isVisible("[data-public-reveal-secret]"), false);
  assert.equal(await page.isVisible("[data-public-reinstall]"), false);

  vm.allowed_actions.push("dns:write", "firewall:write", "reinstall:write", "power:write");
  items.push({ sampled_at: 1800000000, cpu_percent: 23, network_rx_bps: 20, network_tx_bps: 40 });
  await page.click("[data-refresh-public]");
  await page.waitForSelector("[data-public-reinstall]:visible");
  await page.click("#public-tab-1");
  await page.selectOption("#public-chart-mode", "network");
  await page.waitForSelector('[role=slider][aria-label="Network throughput"]');
  await page.click("#public-tab-2");
  await page.fill("#public-dns", "192.0.2.15");
  await page.check("[name=firewall_enabled]");
  await page.click("[data-refresh-public]");
  await page.waitForSelector("[data-refresh-public]:enabled");
  assert.equal(await page.inputValue("#public-dns"), "192.0.2.15");
  assert.equal(await page.isChecked("[name=firewall_enabled]"), true);
  await page.click("#public-dns-form button");
  await page.waitForSelector("#confirm-dialog[open]");
  await page.keyboard.press("Escape");
  assert.equal(writes.length, 0);
  await page.click("#public-dns-form button");
  const dnsWrite = page.waitForResponse(response =>
    new URL(response.url()).pathname === "/api/public/vm/dns" && response.request().method() === "PUT");
  await page.click("#confirm-submit");
  await dnsWrite;
  await page.waitForSelector("#public-dns-form button:enabled");
  assert.equal(writes.length, 1);
  assert.equal(writes[0].method(), "PUT");
  assert.equal(writes[0].headers()["x-csrf-token"], "first-session");
  assert.deepEqual(writes[0].postDataJSON(), { dns_servers: ["192.0.2.15"] });
  assert.equal(await page.isChecked("[name=firewall_enabled]"), true);

  await page.setViewportSize({ width: 1366, height: 900 });
  await page.click("[data-theme-toggle]");
  await page.click("#public-tab-1");
  await setSession("another-session");
  await page.click("[data-public-power=reboot]");
  await page.waitForSelector("#status-error:visible");
  assert.equal(await page.locator("#status-content").count(), 0);
  assert.equal(writes.length, 1);
  assert.deepEqual(errors, []);
  console.log("Customer portal scopes, session changes, metrics, draft preservation and keyboard navigation passed");
} finally {
  await browser.close();
}
