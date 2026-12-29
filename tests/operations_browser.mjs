import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { chromium } from "playwright-core";

const executablePath = [
  process.env.CHROME_PATH, process.env.CHROME_BIN,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
].find(path => path && existsSync(path));
const browser = await chromium.launch({ executablePath, headless: true });
try {
  for (const width of [390, 1366]) {
    const page = await browser.newPage({ viewport: { width, height: 900 } });
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/*", route => route.fulfill({
      contentType: "text/html",
      body: '<div data-maintenance-banner hidden></div><div data-node-maintenance></div><div data-vm-annotations></div>',
    }));
    await page.goto("http://vexa.test/vms/alpha");
    await page.evaluate(() => {
      window.changes = [];
      window.VexaPanel = {
        api: async (url, options = {}) => {
          if (options.method === "PUT") {
            window.changes.push({ url, ...options });
            return { ...options.body, revision: options.body.revision + 1, can_edit: true };
          }
          return url.endsWith("maintenance")
            ? { enabled: false, reason: "", revision: 0, can_edit: true }
            : { vm_id: "original-uuid", tags: ["web"], notes: "initial", revision: 3, can_edit: true };
        },
        confirmAction: async () => true,
        toast: () => {},
      };
    });
    await page.addStyleTag({ path: "static/css/app.css" });
    await page.addScriptTag({ path: "static/js/operations.js" });
    await page.locator("[name=reason]").fill("<b>storage service</b>");
    await page.getByRole("button", { name: "Enable maintenance" }).click();
    const banner = page.locator("[data-maintenance-banner]");
    await banner.waitFor({ state: "visible" });
    assert.equal(await banner.locator("b").count(), 0);
    assert.ok((await banner.textContent()).includes("<b>storage service</b>"));
    await page.getByRole("button", { name: "End maintenance" }).click();
    await banner.waitFor({ state: "hidden" });

    const notes = page.locator("[name=notes]");
    await notes.fill("<b>test</b>");
    await page.locator("[name=tags]").fill("foo, bar");
    await page.getByRole("button", { name: "Save tags and notes" }).click();
    await notes.fill("new edits");
    await page.getByRole("button", { name: "Discard changes" }).click();
    assert.equal(await notes.inputValue(), "<b>test</b>");
    const changes = await page.evaluate(() => window.changes);
    assert.equal(changes.length, 3);
    assert.deepEqual(changes[1].body, { enabled: false, reason: "", revision: 1 });
    assert.equal(changes[2].url, "/api/v1/vms/alpha/annotations");
    assert.deepEqual(changes[2].body, {
      vm_id: "original-uuid", revision: 3, notes: "<b>test</b>", tags: ["foo", "bar"],
    });
    assert.deepEqual(errors, []);
    await page.close();
  }
  console.log("Node maintenance and annotations passed desktop and mobile checks");
} finally {
  await browser.close();
}
