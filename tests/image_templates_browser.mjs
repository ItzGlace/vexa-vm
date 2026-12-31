import { chromium } from "playwright-core";
import { readFileSync, existsSync } from "node:fs";
import assert from "node:assert/strict";

const templates = JSON.parse(readFileSync("src/routes/api/image_templates.json", "utf8"));
const images = [
  [{ id: "driver", name: "Driver ISO", os_family: "virtio-win", available: true, architecture: "x86_64" }, "windows"],
  [{ id: "missing", name: "Unverified driver", os_family: "virtio-win", available: false, architecture: "x86_64" }, "windows"],
  [{ name: "Custom WindowsServer2025_x64" }, "windows"],
  [{ name: "chr-7.17.img", os_family: "linux" }, "mikrotik"],
  [{ name: "Custom", os_family: "linux", slug: "debian-13" }, "debian"],
  [{ name: "Custom", local_path: "/images/Ubuntu24.04-desktop.iso" }, "ubuntu"],
  [{ name: "Custom", source_url: "https://example.org/Rocky-9.qcow2?copy=ubuntu" }, "rockylinux"],
  [{ name: "Darwin", slug: "../fake.svg\" onerror=\"alert(1)" }, "disc"],
];
const content = readFileSync("templates/isos.html", "utf8").split("{% block content %}")[1].split("{% endblock content %}")[0];
const executablePath = [
  process.env.CHROME_PATH, "/usr/bin/google-chrome", "/usr/bin/chromium",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
].find((path) => path && existsSync(path));
const browser = await chromium.launch({ executablePath });
try {
  for (const width of [390, 1320]) {
    const page = await browser.newPage({ viewport: { width, height: 860 } });
    page.setDefaultTimeout(5000);
    const requests = [];
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/*", async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname;
      if (path === "/isos") {
        return route.fulfill({ contentType: "text/html", body: `<!doctype html><meta name="csrf-token" content="test">
          <link rel="stylesheet" href="/static/css/app.css"><link rel="stylesheet" href="/static/css/admin.css">
          <body data-page="isos">${content}<script src="/static/js/app.js"></script>
          <script src="/static/js/admin.js"></script><script src="/static/js/images.js"></script></body>` });
      }
      if (/^\/static\/images\/os\/[a-z]+\.svg$/.test(path)) return route.fulfill({ path: "." + path });
      if (["/static/css/app.css", "/static/css/admin.css", "/static/js/app.js", "/static/js/admin.js", "/static/js/images.js"].includes(path)) {
        return route.fulfill({ path: "." + path });
      }
      if (path === "/api/v1/isos" && request.method() === "GET") {
        return route.fulfill({ json: { templates, items: images.map(([item], i) => ({ id: String(i), ...item })) } });
      }
      if (request.method() === "POST") {
        requests.push([path, request.postDataJSON(), request.headers()["x-csrf-token"]]);
        return route.fulfill({ json: { image: { id: "test-image" } } });
      }
      return route.fulfill({ json: {} });
    });
    await page.goto("http://127.0.0.1/isos");
    const logos = page.locator("#image-grid img[data-os-logo]");
    await logos.first().waitFor();
    assert.deepEqual(await logos.evaluateAll(async icons => {
      await Promise.all(icons.map(icon => icon.decode()));
      return icons.map(icon => icon.dataset.osLogo);
    }), images.map(([, brand]) => brand));
    assert.equal(await page.locator("#image-grid [onerror]").count(), 0);
    assert.deepEqual(await page.evaluate(items => items.map(item => {
      const box = document.createElement("div");
      box.innerHTML = window.VexaPanel.imageLogo(item);
      return box.firstChild.dataset.osLogo;
    }), templates), templates.map(item => ({ "virtio-win": "windows", rocky: "rockylinux" })[item.os_family] || item.os_family));
    const form = page.locator("#image-import-form");
    const field = (name) => form.locator('[name="' + name + '"]');
    await page.locator("[data-open-image-dialog]").first().click();
    await field("template_id").selectOption("windows-11");
    assert.equal(await field("driver_image_id").locator("option").count(), 2);
    assert.equal(await field("sha256").evaluate((input) => input.required), true);
    assert.equal(await field("provisioning_mode").inputValue(), "manual");
    await field("driver_image_id").selectOption("driver");
    assert.equal(await field("provisioning_mode").inputValue(), "automatic");
    await field("windows_image_index").fill("65");
    assert.equal(await field("windows_image_index").evaluate((input) => input.checkValidity()), false);
    await field("template_id").selectOption(templates[0].id);
    assert.equal(await field("url").inputValue(), templates[0].url);
    assert.equal(await field("sha256").inputValue(), templates[0].sha256);
    assert.equal(await field("sha256").evaluate((input) => input.readOnly), true);
    assert.equal(await field("driver_image_id").isDisabled(), true);
    await form.locator('[type="submit"]').click();
    await page.locator("#image-dialog").waitFor({ state: "hidden" });
    assert.deepEqual(requests.map(([path]) => path), ["/api/v1/isos", "/api/v1/isos/test-image/verify"]);
    assert.equal(requests[0][1].template_id, templates[0].id);
    assert.equal(requests[0][1].driver_image_id, null);
    assert.equal(requests[0][1].install_mode, "cloud_init");
    assert.equal(requests[0][1].checksum_sha256, templates[0].sha256);
    assert.ok(requests.every((request) => request[2] === "test"));
    assert.deepEqual(errors, []);
    await page.close();
  }
  console.log("Image template browser tests passed");
} finally {
  await browser.close();
}
