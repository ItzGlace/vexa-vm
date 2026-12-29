import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 350, height: 760 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  const writes = [];
  page.on("pageerror", error => errors.push(error.message));
  const sample = {
    metric: "vm_traffic", vm_id: "v1", vm_name: "<img src=x onerror=alert(1)>",
    threshold: 90, value: 96.3, sampled_at: 150, opened_at: 120, closed_at: null, stale: true,
  };
  let policy = {
    revision: 0, host_cpu: null, host_memory: null, host_storage: null, vm_cpu: null, vm_traffic: 90,
  };
  let writable = true;
  let status = 200;
  let conflict = false;
  const dialog = readFileSync("templates/base.html", "utf8").match(/<dialog id="confirm-dialog"[\s\S]*?<\/dialog>/)[0];
  await page.route("https://panel.invalid/**", async route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/v1/alerts") {
      if (status !== 200) return route.fulfill({ status, json: { error: { message: "Access refused" } } });
      if (request.method() === "PUT") {
        assert.equal(request.headers()["x-csrf-token"], "isolated-request-token");
        const body = request.postDataJSON();
        writes.push(body);
        if (conflict) return route.fulfill({ status: 409, json: { error: { message: "Conflict" } } });
        policy = { ...body, revision: policy.revision + 1 };
      }
      return route.fulfill({ json: {
        policy, can_write: writable, alerts: [sample, { ...sample, closed_at: 151, reason: "recovered" }],
        active_count: 1, notifications: "mock",
      } });
    }
    return route.fulfill({ contentType: "text/html", body: `
      <meta name="csrf-token" content="isolated-request-token">
      <section class="panel" id="${path === "/settings" ? "alert-settings" : "alert-feed"}" hidden></section>
      <div id="toast-region"></div>${dialog}` });
  });
  async function open(path) {
    await page.goto(`https://panel.invalid${path}`);
    await page.addStyleTag({ path: "static/css/app.css" });
    for (const name of ["app", "tables", "alerts"]) {
      await page.addScriptTag({ path: `static/js/${name}.js` });
    }
  }
  await open("/settings");
  const cpu = page.getByRole("spinbutton", { name: "Host CPU threshold" });
  const save = page.getByRole("button", { name: "Save thresholds" });
  await cpu.waitFor();
  assert(await cpu.isDisabled());
  assert(await save.isDisabled());
  assert.equal(await page.locator("img").count(), 0);
  assert.match(await page.locator("tbody").textContent(), /Recovered/);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.getByRole("checkbox", { name: "Enable Host CPU" }).press("Space");
  await cpu.fill("101");
  await save.click();
  assert.equal(await page.locator("#confirm-dialog[open]").count(), 0);
  await cpu.fill("85");
  await save.click();
  assert.match(await page.locator("#confirm-message").textContent(), /Host CPU.*85%/);
  await page.keyboard.press("Escape");
  assert.equal(writes.length, 0);
  await save.click();
  await page.locator("#confirm-submit").click();
  await page.getByText("Alert thresholds saved").waitFor();
  assert.deepEqual(writes[0], { ...policy, revision: 0, host_cpu: 85 });
  assert(await save.isDisabled());

  conflict = true;
  await page.getByRole("checkbox", { name: "Enable VM traffic" }).uncheck();
  await save.click();
  await page.locator("#confirm-submit").click();
  await page.getByText(/Another administrator/).waitFor();
  assert.deepEqual(writes[1], { ...policy, vm_traffic: null });
  writable = false;
  await page.getByRole("button", { name: "Refresh" }).click();
  await page.locator("#confirm-submit").click();
  await page.getByText("Read only").waitFor();
  assert(await cpu.isDisabled());
  assert.equal(await save.count(), 0);

  await page.setViewportSize({ width: 1320, height: 900 });
  await open("/overall");
  await page.getByText("1 active alert").waitFor();
  assert.equal(await page.locator("#alert-feed li").count(), 1);
  assert.equal(await page.locator("img").count(), 0);
  assert.match(await page.locator("#alert-feed li").textContent(), /Stale sample/);
  assert.equal(await page.locator("#alert-feed a").getAttribute("href"), "/settings#alerts");
  status = 503;
  await open("/settings");
  await page.getByText("Retry").waitFor();
  status = 403;
  await page.getByText("Retry").click();
  await page.getByText(/permission to view/).waitFor();
  assert.equal(await page.locator("#alert-settings input").count(), 0);
  assert.deepEqual(errors, []);
  console.log("Alert thresholds, CSRF, validation, conflict, history and overview passed.");
} finally {
  await browser.close();
}
