import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { chromium } from "playwright-core";

const executablePath = [
  process.env.CHROME_PATH, process.env.CHROME_BIN, "/usr/bin/google-chrome", "/usr/bin/chromium",
  "C:/Program Files/Google/Chrome/Application/chrome.exe", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
].find(path => path && existsSync(path));
const browser = await chromium.launch({executablePath});
try {
  const page = await browser.newPage({ viewport: {width: 360, height: 760} });
  page.setDefaultTimeout(5000);
  await page.setContent('<main data-vm-panel="storage" class="hidden"><div id="vm-media"></div></main>');
  await page.addStyleTag({ path: "static/css/app.css" });
  await page.addScriptTag({ path: "static/js/media.js" });
  await page.evaluate(() => {
    window.calls = [];
    const data = {
      name: "demo", can_autostart: true, autostart: false, stopped: true, can_change: true,
      images: [{id: "drivers", name: "VirtIO drivers <img src=x>"}],
      drives: [{target: "sdb", present: true, protected: true, image_id: null},
               {target: "sde", present: false, protected: false, image_id: null}]
    };
    window.VexaMedia.init({
      id: "vm1", toast() {}, loadVmDetail() {}, confirmAction: async () => true,
      api: async (path, request) => {
        window.calls.push({path, request});
        if (request?.method === "PUT") data.drives[1].image_id = request.body.image_id;
        if (request?.method === "PATCH") data.autostart = request.body.autostart;
        return structuredClone(data);
      }
    });
  });
  assert.equal(await page.evaluate(() => window.calls.length), 0);
  await page.locator("main").evaluate(panel => panel.classList.remove("hidden"));
  const select = page.locator("#optical-sde");
  await select.waitFor();
  assert.equal(await page.locator("select").count(), 1, "protected seed cannot be changed");
  assert.equal(await page.locator("img").count(), 0);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await select.selectOption("drivers");
  await page.getByRole("button", {name: "Mount ISO"}).click();
  await page.waitForFunction(() => window.calls.length >= 3);
  assert.deepEqual(await page.evaluate(() => window.calls[1]), {
    path: "/api/v1/vms/vm1/media", request: {
      method: "PUT", body: {target: "sde", image_id: "drivers", expected_image_id: null, confirmation: "demo"}
    }
  });
  await select.selectOption("");
  await page.getByRole("button", {name: "Eject"}).click();
  await page.waitForFunction(() => window.calls.length >= 5);
  assert.deepEqual(await page.evaluate(() => window.calls[3].request.body), {
    target: "sde", image_id: null, expected_image_id: "drivers", confirmation: "demo"
  });
  await page.getByRole("checkbox").click();
  await page.waitForFunction(() => window.calls.length >= 7);
  assert.deepEqual(await page.evaluate(() => window.calls[5]), {
    path: "/api/v1/vms/vm1", request: {method: "PATCH", body: {autostart: true}}
  });
  assert.equal(await page.getByRole("checkbox").isChecked(), true);
  console.log("Mobile storage tab loads on demand, protects seed media, mounts, ejects and updates startup policy.");
} finally {
  await browser.close();
}
