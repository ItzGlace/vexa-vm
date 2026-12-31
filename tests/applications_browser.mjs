import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

// Only this origin is intercepted. Never contact a hypervisor or launch an installer.
const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 850 } });
  page.setDefaultTimeout(6000);
  const errors = [], writes = [];
  page.on("pageerror", error => errors.push(error.message));
  const app = {
    id: "nginx", name: "Nginx", category: "Web servers", version: "Guest distribution",
    description: "Web server and reverse proxy.", status: "Debian or Ubuntu", access: "Use localhost",
    installable: true, control_panel: false, retry_safe: true, license: "BSD-2-Clause",
    source: "https://nginx.org/en/linux_packages.html", oses: ["debian", "ubuntu"], ports: ["80/tcp"],
    min_vcpus: 1, min_memory_mib: 1024, min_disk_gib: 8,
    fields: [{ name: "startup", label: "Service startup", default: "Package default", options: ["Package default", "Enable at boot"], help: "Startup policy" }],
  };
  const catalog = { items: [
    app, { ...app, name: "Manual only <img>", id: "manual", source: "javascript:void(0)", installable: false },
    ...Array.from({ length: 12 }, (_, i) => ({ ...app, name: `Test ${i}`, id: `test${i}`, min_vcpus: 8 })),
  ], can_install: true };
  const guest = { id: "vm-1", name: "web-01", state: "running", os_family: "linux", vcpus: 2, memory_mib: 2048, disk_gib: 24 };
  const jobs = { items: [], can_install: true, os_id: "debian" };
  const markup = readFileSync("templates/applications.html", "utf8").split("{% block content %}")[1].split("{% endblock content %}")[0];
  const create = `<form><input id="create-name" value="web-02"><input id="create-cpu" value="2">
    <input id="create-ram" value="2048"><input id="create-disk" value="20">
    <input type="checkbox" checked name="start_after_create"><input id="hardware-guest_agent" type="checkbox" checked>
    <div data-market-create></div></form>`;
  let deny = false;
  await page.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    if (url.origin !== "http://panel.test") return route.abort();
    if (path.startsWith("/static/")) return route.fulfill({ path: path.slice(1) });
    if (["/applications", "/vms/create", "/vms/vm-1"].includes(path)) {
      const html = path === "/applications" ? markup : path === "/vms/create" ? create : '<div data-market-detail></div>';
      return route.fulfill({ contentType: "text/html", body: `<!doctype html><meta charset="utf-8"><meta name="csrf-token" content="test-token">
        <link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/applications.css">
        <main class="p-4">${html}</main>` });
    }
    if (path === "/api/v1/applications") return route.fulfill({ json: catalog });
    if (path === "/api/v1/vms") return route.fulfill({ json: { items: [guest] } });
    if (path === "/api/v1/vms/vm-1") return route.fulfill({ json: { vm: guest } });
    if (path !== "/api/v1/vms/vm-1/applications") return route.abort();
    if (req.method() === "GET") return route.fulfill({ json: jobs });
    assert.equal(req.method(), "POST");
    assert.equal(req.headers()["x-csrf-token"], "test-token");
    writes.push(req.postDataJSON());
    if (deny) return route.fulfill({ status: 403, json: { error: { message: "Denied by policy." } } });
    const installation = { id: `job${writes.length}`, application_id: "nginx", logs: ["<img src=x>"], updated_at: 1740120500,
      progress_percent: 10, status: "running", retry_safe: false };
    jobs.items.unshift(installation);
    jobs.can_install = false;
    return route.fulfill({ status: 202, json: { installation } });
  });

  async function load(path) {
    await page.goto(`http://panel.test${path}`);
    for (const name of ["app", "applications"]) await page.addScriptTag({ url: `/static/js/${name}.js?v=test` });
  }
  const row = page.locator('[data-app-id="nginx"]');
  const consent = page.locator("[data-consent]");
  const install = page.locator("[data-install]");
  const search = page.getByLabel("Search applications");
  const noOverflow = () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth);
  await load("/applications");
  await row.click();
  assert.equal(await install.count(), 0, "No implicit target");
  await page.keyboard.press("Escape");
  await page.locator("[data-next]").click();
  await page.locator('[data-app-id="manual"]').click();
  assert.equal(await page.locator("dialog a, dialog img, dialog [data-install]").count(), 0);
  await page.keyboard.press("Escape");
  await page.locator("[data-guest]").selectOption(guest.id);
  await page.getByText("No installations recorded for this guest.").waitFor();
  await page.locator("[data-filter]").selectOption("ready");
  await row.waitFor();
  assert.equal(await page.locator(".market-row").count(), 1);
  await page.setViewportSize({ width: 360, height: 720 });
  assert.ok(await noOverflow());
  await row.click();
  assert.equal(await install.isDisabled(), true);
  await page.locator("[data-option]").selectOption("Enable at boot");
  await consent.check();
  await page.locator("[data-timeout]").fill("119");
  await install.click();
  assert.equal(writes.length, 0);
  await page.locator("[data-timeout]").fill("600");
  await install.click();
  await page.getByText("running · 10%").waitFor();
  assert.deepEqual(writes[0], { application_id: "nginx", confirm: true, timeout_seconds: 600, options: { startup: "Enable at boot" } });
  Object.assign(jobs.items[0], { status: "failed", retry_safe: true });
  jobs.can_install = true;
  await page.getByText("failed", { exact: true }).waitFor();
  await page.locator("summary").first().click();
  assert.equal(await page.locator(".market-log img").count(), 0);
  await page.locator("[data-retry]").click();
  assert.equal(await page.locator("[data-option]").count(), 0);
  deny = true;
  await consent.check();
  await install.click();
  await page.getByText(/Denied by policy/).waitFor();
  assert.deepEqual(writes[1], { application_id: "nginx", confirm: true, timeout_seconds: 900, retry_of: "job1" });
  assert.equal(await consent.isChecked(), false);
  await page.keyboard.press("Escape");
  Object.assign(jobs.items[0], { status: "succeeded", retry_safe: false, access: "Use localhost" });
  await load("/vms/vm-1");
  await page.locator("summary").first().click();
  await page.getByText("Use localhost").waitFor();
  await row.click();
  assert.equal(await install.count(), 0, "Guest already has this app");
  jobs.items[0].retired = true;
  await load("/vms/vm-1");
  await page.getByText("succeeded · Previous OS").waitFor();
  await page.locator("summary").first().click();
  assert.equal(await page.getByText("Use localhost").count(), 0, "Hide outdated access details");
  await row.click();
  assert.equal(await install.count(), 1, "Reinstalling the OS clears previous application conflicts");
  await load("/vms/create");
  await page.evaluate(() => document.dispatchEvent(new CustomEvent("vexa:image", { detail: {
    mode: "automatic", os_family: "linux", name: "Debian 12", cloudInit: true,
  } })));
  await page.locator("[data-choose]").click();
  await search.fill("nginx");
  await row.click();
  await consent.check();
  await install.click();
  assert.equal(writes.length, 2, "VM creation collects approval without immediate submission");
  const data = await page.evaluate(() => window.VexaApplications.creationPayload());
  assert.equal(data.application.application_id, "nginx");
  assert.equal(data.application.confirm, true);
  assert.ok(await noOverflow());
  await page.locator("#hardware-guest_agent").uncheck();
  await assert.rejects(page.evaluate(() => window.VexaApplications.creationPayload()), /QEMU Guest Agent/);
  await page.locator("[data-remove]").click();
  assert.deepEqual(await page.evaluate(() => window.VexaApplications.creationPayload()), {});

  // Visit every catalog page. A missing SVG symbol can have a sized outer
  // <svg> even when the <use> paints nothing, so check the actual artwork.
  const brands = [
    "3x-ui", "aapanel", "apache", "cgpanel", "cloudpanel", "coolify", "cpanel", "cyberpanel",
    "directadmin", "docker", "docker-compose", "gitea", "gitlab", "grafana", "haproxy",
    "hestiacp", "imonitor", "mariadb", "mysql", "nextcloud", "nginx", "php", "portainer",
    "postgresql", "prometheus", "pterodactyl", "redis", "uptime-kuma", "webmin", "wordpress",
  ];
  catalog.items = brands.map(id => ({ ...app, name: id, id }));
  await load("/applications");
  await page.locator("[data-app-id]").first().waitFor();
  const seen = [];
  while (true) {
    await page.waitForFunction(() => [...document.querySelectorAll("[data-app-id]")].every(row => {
      const key = row.dataset.appId.replaceAll("-", "");
      const png = row.querySelector(".market-icon img");
      if (png) return png.getAttribute("src") === `/static/images/apps/${key}.png?v=test` && png.naturalWidth > 0;
      const mark = row.querySelector(".market-icon use");
      return mark?.getAttribute("href") === `/static/images/applications.svg?v=test#${key}`
        && mark.getBBox().width > 0 && mark.getBBox().height > 0;
    }));
    seen.push(...await page.locator("[data-app-id]").evaluateAll(rows => rows.map(row => row.dataset.appId)));
    if (await page.locator("[data-next]").isDisabled()) break;
    await page.locator("[data-next]").click();
  }
  assert.deepEqual(seen.sort(), brands.sort());
  assert.deepEqual(errors, []);
  console.log("Application discovery, compatibility, consent, CSRF, progress, retry and creation passed.");
} finally {
  await browser.close();
}
