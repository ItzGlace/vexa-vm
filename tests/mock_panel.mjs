/** Full browser smoke test. Always creates its own server, token store and mock domains. */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright-core";

const root = mkdtempSync(join(tmpdir(), "vexa-panel-"));
const shots = process.env.VEXA_TEST_SCREENSHOTS;
if (shots) mkdirSync(shots, {recursive: true});
const listener = createServer().listen(0, "127.0.0.1");
await once(listener, "listening");
const address = "127.0.0.1:" + listener.address().port;
await new Promise(done => listener.close(done));
const url = "http://" + address;
const password = "Aa1!" + randomBytes(24).toString("hex");
const exe = process.platform === "win32" ? "vexa-vm.exe" : "vexa-vm";
const command = resolve(process.env.CARGO_TARGET_DIR || "target", "debug", exe);
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("VEXA_")));
const server = spawn(command, [], {
  windowsHide: true, cwd: process.env.VEXA_TEST_CWD || root,
  env: {
    ...env, VEXA_BIND: address, VEXA_PUBLIC_URL: url, VEXA_HYPERVISOR: "mock",
    VEXA_MASTER_KEY: randomBytes(32).toString("base64"), VEXA_BOOTSTRAP_PASSWORD: password,
    VEXA_DATABASE: join(root, "node.db"), VEXA_VM_STORAGE: join(root, "disks"),
    VEXA_ISO_STORAGE: join(root, "isos"), VEXA_CLOUD_INIT_STORAGE: join(root, "seeds"),
    VEXA_GUEST_TOOLS_SOCKET_DIR: join(root, "channels"), VEXA_METRICS_INTERVAL_SECONDS: "5",
    VEXA_TEMPLATE_DIR: resolve("templates").replaceAll("\\", "/"), VEXA_STATIC_DIR: resolve("static"),
  }, stdio: ["ignore", "ignore", "inherit"],
});
let browser;
try {
  await once(server, "spawn");
  for (let i = 0; i < 100; i++) {
    assert.equal(server.exitCode, null, "mock process stopped");
    const response = await fetch(url + "/healthz").catch(() => null);
    if (response?.ok) {
      assert.equal((await response.json()).backend, "mock");
      break;
    }
    await delay(150);
  }
  const chrome = [process.env.CHROME_PATH, "/usr/bin/google-chrome", "/usr/bin/chromium",
    "C:/Program Files/Google/Chrome/Application/chrome.exe"].find(p => p && existsSync(p));
  browser = await chromium.launch({executablePath: chrome, headless: true});
  const page = await browser.newPage({viewport:{width:1440,height:960}, colorScheme:"light"});
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on("pageerror", e => errors.push(new URL(page.url()).pathname + " " + e.message));
  page.on("response", r => {
    if (r.status() >= 400) errors.push(r.status() + " " + new URL(r.url()).pathname);
  });
  async function capture(name) {
    await page.evaluate(() => document.fonts.ready);
    await delay(350);
    if (shots) await page.screenshot({path:join(shots,name + ".png"),animations:"disabled"});
    const gap = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (gap > 2) errors.push(name + " overflows horizontally by " + gap + "px");
  }
  await page.goto(url + "/vms");
  assert.equal(new URL(page.url()).pathname, "/login");
  await capture("sign-in");
  await page.fill("#login-username", "admin");
  await page.fill("#login-password", password);
  await page.click("#login-form [type=submit]");
  await page.waitForURL(url + "/overall");
  const id = await page.evaluate(async () => {
    // RFC 5737 and RFC 3849 only. These pools live in the temporary database.
    for (const [name,cidr,gateway] of [
      ["Lab IPv4","198.51.100.0/28","198.51.100.1"],
      ["Lab IPv6","2001:db8:42::/124","2001:db8:42::1"],
    ]) {
      await window.VexaPanel.api("/api/v1/network/pools", {method:"POST",body:{
        name,cidr,gateway,scope:"public",bridge:"virbr0",mtu:1500,enabled:true,reserved:[],
      }});
    }
    let id;
    for (const [n,name] of ["edge-proxy","web-01","analytics","build-runner","staging"].entries()) {
      const created = await window.VexaPanel.api("/api/v1/vms", {method:"POST",body:{
        name, hostname: name + ".example.test", os_family:"linux", vcpus:n === 2 ? 2 : 1,
        memory_mib:n === 2 ? 2048 : 1024, disk_gib:16 + n*8, start:n !== 4, root_username:"root",
        ip_addresses: ["198.51.100." + (2 + n), "2001:db8:42::" + (2 + n)],
        traffic_limit_bytes: (n + 1) * 256 * 1024**3, network_limit_mbps:500,
      }});
      if (!id) id = created.vm.id;
    }
    return id;
  });
  for (let attempt = 0; ; attempt++) {
    const {items} = await page.evaluate(() => window.VexaPanel.api("/api/v1/vms"));
    assert.equal(items.length, 5);
    assert(!items.some(vm => vm.state === "error"), "mock create job failed");
    if (items.every(vm => vm.state !== "creating")) break;
    assert(attempt < 60, "timed out waiting for VM creation jobs");
    await delay(500);
  }
  const routes = {overview:"/overall", machines:"/vms", create:"/vms/create", detail:"/vms/" + id,
    network:"/network", images:"/isos", applications:"/applications", activity:"/logs", settings:"/settings", docs:"/docs"};
  for (const layout of ["desktop","mobile"]) {
    if (layout === "mobile") {
      await page.setViewportSize({width:390, height:844});
      await page.emulateMedia({colorScheme:"dark"});
      await page.evaluate(() => localStorage.removeItem("vexa.theme"));
    }
    for (const [name, path] of Object.entries(routes)) {
      const res = await page.goto(url + path);
      assert.equal(res.status(),200,path);
      assert.equal(new URL(page.url()).pathname,path);
      await page.locator("main").first().waitFor({state:"visible"});
      assert.equal(await page.locator("html").getAttribute("data-theme"), layout === "mobile" ? "dark" : "light");
      await capture(name + "-" + layout);
      if (name === "settings") {
        await page.click('[data-settings-tab="mcp"]');
        await page.locator('[data-settings-panel="mcp"]').waitFor({state:"visible"});
        await page.waitForFunction(() => document.querySelector("#mcp-bridge-version")?.textContent.includes("stdio"));
        await page.fill("#mcp-script-path", "/opt/tools/vexa_mcp.py");
        await page.waitForFunction(() => document.querySelector("#mcp-config")?.textContent.includes("vexa_mcp.py"));
        await capture("mcp-" + layout);
      }
      if (layout === "desktop" && name === "machines") {
        await page.locator("[data-theme-toggle]:visible").first().click();
        await capture("machines-dark");
        await page.locator("[data-theme-toggle]:visible").first().click();
      }
    }
  }
  assert.deepEqual([...new Set(errors)], []);
  console.log("Mock admin page, navigation, session, creation, MCP and responsive checks passed");
} finally {
  await browser?.close();
  if (server.pid && server.exitCode === null) {
    const closed = once(server, "close");
    server.kill();
    await closed;
  }
  rmSync(root, {recursive:true,force:true,maxRetries:4});
}
