import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const detail = readFileSync("templates/vm_detail.html", "utf8");
const dialog = readFileSync("templates/base.html", "utf8").match(/<dialog id="confirm-dialog"[\s\S]*?<\/dialog>/)[0];
const reuse = detail.match(/<button [^>]*data-reuse-resources[^>]*>[^<]*<\/button>/)[0];
const browser = await chromium.launch(process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/*", route => {
    const path = new URL(route.request().url()).pathname;
    assert.equal(route.request().method(), "GET");
    if (path === "/vms/test") return route.fulfill({ contentType: "text/html", body: reuse });
    if (path === "/vms/create") return route.fulfill({ contentType: "text/html", body: dialog +
      '<form><input type="number" name="cpu" max="8"><input type="number" name="ram_mb" max="8192">' +
      '<input type="number" name="disk_gb" max="100"><div id="resource-profiles"></div></form>' });
    if (path === "/api/v1/vms/test") return route.fulfill({ json: { vm: {
      vcpus: 2, memory_mib: 2048, disk_gib: 32, name: "do-not-copy", traffic_limit_bytes: 100, ssh_keys: ["example"],
    } } });
    return route.abort();
  });
  const load = async () => {
    for (const name of ["app", "resource-profiles"]) await page.addScriptTag({ path: "static/js/" + name + ".js" });
  };
  await page.goto("http://test.local/vms/test");
  await load();
  await page.locator("[data-reuse-resources]").click();
  await page.waitForURL("http://test.local/vms/create#sizes=2,2048,32");
  await load();
  await page.evaluate(() => {
    const form = document.querySelector("#resource-profiles").closest("form");
    const capacity = { cpu: 8, ramMiB: 8192, diskGiB: 100 };
    window.VexaResourceProfiles.init(form, window.VexaPanel.confirmAction);
    void window.VexaResourceProfiles.offerReuse(form, capacity, window.VexaPanel.confirmAction);
  });
  await page.locator("#confirm-submit").click();
  await page.waitForFunction(() => document.querySelector("[name=cpu]").value === "2");
  assert.equal(page.url(), "http://test.local/vms/create");
  assert.equal(await page.locator('[name="cpu"]').inputValue(), "2");
  assert.equal(await page.locator('[name="ram_mb"]').inputValue(), "2048");
  assert.equal(await page.locator('[name="disk_gb"]').inputValue(), "32");
  const file = { name: "sizing.json", mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify([{ label: "Medium", cpu: 4, ram_mb: 4096, disk_gb: 64, password: "ignored" }])) };
  await page.locator('[type="file"]').setInputFiles(file);
  await page.locator("#confirm-submit").click();
  await page.locator("[data-apply]").click();
  assert.equal(await page.locator('[name="cpu"]').inputValue(), "4");
  const download = page.waitForEvent("download");
  await page.locator("[data-export]").click();
  const stream = await (await download).createReadStream();
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  assert.deepEqual(JSON.parse(Buffer.concat(chunks)), [{ label: "Medium", cpu: 4, ram_mb: 4096, disk_gb: 64 }]);
  assert.deepEqual(errors, []);
  console.log("Resource reuse and validated template import/export passed.");
} finally {
  await browser.close();
}
