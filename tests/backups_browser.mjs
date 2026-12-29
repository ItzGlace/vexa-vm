import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

// Load the shipping API/CSRF client and confirmation dialog in an isolated origin.
const dialog = readFileSync("templates/base.html", "utf8").match(/<dialog id="confirm-dialog"[\s\S]*?<\/dialog>/)[0];
const detail = readFileSync("templates/vm_detail.html", "utf8");
assert.equal(detail.match(/id="vm-backups"/g)?.length, 1, "VM detail needs one backup section");
assert.equal(detail.match(/src="\/static\/js\/backups\.js/g)?.length, 1, "VM detail needs one backup controller");
const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 360, height: 720 } });
  page.setDefaultTimeout(7000);
  const errors = [], writes = [];
  page.on("pageerror", error => errors.push(error.message));
  const payload = {
    vm_name: "test-guest", mock: true, powered_off: false,
    schedule: { enabled: false, hour_utc: 2, retain: 7 }, backups: [],
  };
  let forbidden = false;
  const record = {
    id: "9edca7b8-f059-4ebb-8fc7-b62818319dda", created_at: 1740120500, status: "complete",
    origin: "manual", size_bytes: 1024 ** 3, sha256: "a".repeat(64),
  };
  await page.route("**/*", async route => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (path === "/vms/test-guest") {
      return route.fulfill({ contentType: "text/html", body: `
        <meta name="csrf-token" content="fixture"><link rel="stylesheet" href="/static/css/app.css">
        <section data-vm-panel="protection" class="hidden"><div id="vm-backups"></div></section>${dialog}` });
    }
    if (path === "/static/css/app.css") return route.fulfill({ path: "static/css/app.css" });
    if (!path.startsWith("/api/v1/vms/test-guest/backups")) return route.abort();
    if (forbidden) return route.fulfill({ status: 403, json: { error: "forbidden" } });
    if (req.method() === "GET") return route.fulfill({ json: payload });
    const body = req.postDataJSON();
    writes.push({ path, method: req.method(), csrf: req.headers()["x-csrf-token"], body });
    if (req.method() === "PUT") payload.schedule = body;
    else if (path.endsWith("/verify")) payload.backups[0].status = "verifying";
    else payload.backups = [record, { ...record, id: "older", status: "failed", message: "<img src=x onerror=alert(1)>" }];
    return route.fulfill({ status: 202, json: {} });
  });
  await page.goto("http://panel.test/vms/test-guest");
  for (const filename of ["app", "tables", "backups"]) {
    await page.addScriptTag({ path: `static/js/${filename}.js` });
  }
  await page.locator("[data-vm-panel]").evaluate(tab => tab.classList.remove("hidden"));
  await page.getByText("No backup jobs yet.").waitFor();
  const create = page.locator("[data-create]");
  const refresh = page.locator("[data-refresh]");
  assert.equal(await create.isDisabled(), true);
  assert.equal(await page.locator("[data-mock]").isVisible(), true);
  const time = page.getByLabel("Time (UTC)");
  assert.equal(await time.isDisabled(), true);
  await page.getByLabel("Daily backup").check();
  await time.selectOption("13");
  await page.getByLabel("Keep latest").fill("3");
  const save = page.getByRole("button", { name: "Save policy" });
  await save.click();
  assert.match(await page.locator("#confirm-message").innerText(), /13:00 UTC[\s\S]*latest 3/);
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => !document.querySelector("[data-refresh]").disabled);
  assert.equal(writes.length, 0);
  await save.click();
  const submit = page.locator("#confirm-submit");
  assert.equal(await submit.isDisabled(), true);
  await page.locator("#confirm-phrase").fill(payload.vm_name);
  await submit.click();
  await page.waitForFunction(() => !document.querySelector("[data-refresh]").disabled);
  assert.deepEqual(writes[0], {
    path: "/api/v1/vms/test-guest/backups", method: "PUT", csrf: "fixture",
    body: { enabled: true, hour_utc: 13, retain: 3, confirmation: payload.vm_name },
  });
  payload.powered_off = true;
  await refresh.click();
  await create.click();
  await page.locator("#confirm-phrase").fill(payload.vm_name);
  await submit.click();
  const verify = page.locator("[data-verify]");
  await verify.waitFor();
  assert.equal(writes[1].body.confirmation, payload.vm_name);
  assert.equal(await page.locator("tbody img").count(), 0);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await verify.click();
  await submit.click();
  await page.getByText("Backup 9edca7b8 is verifying.").waitFor();
  assert.equal(await create.isDisabled(), true);
  assert.equal(writes[2].path, `/api/v1/vms/test-guest/backups/${record.id}/verify`);
  payload.backups[0].status = "complete";
  await verify.waitFor(); // poll returns the updated state
  forbidden = true;
  await refresh.click();
  await page.getByText("Administrator access is required.").waitFor();
  assert.equal(await verify.isVisible(), false);
  assert.deepEqual(errors, []);
  console.log("Backup policy, confirmation, CSRF, cold-only guard, verify, polling and access-state tests passed.");
} finally {
  await browser.close();
}
