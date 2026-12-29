import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.setDefaultTimeout(4000);
  await page.setContent(`
    <div class="overflow-x-auto">
      <table class="data-table min-w-[1050px]" aria-label="Activity">
        <thead><tr><th>Time</th><th>Source IP</th><th>Size</th><th>Actions</th></tr></thead>
        <tbody id="audit-log-body"><tr><td colspan="4">Loading</td></tr></tbody>
      </table>
    </div>
    <div id="ignore">
      <table class="data-table" data-no-enhance><thead><tr><th>X</th></tr></thead><tbody></tbody></table>
      <table class="data-table"><thead><tr><th><input type="checkbox"></th><th>IP</th></tr></thead><tbody></tbody></table>
      <table class="data-table"><thead><tr><th>Name</th></tr></thead><tbody id="vms-table-body"></tbody></table>
    </div>
    <div id="interfaces"></div>`);
  await page.addStyleTag({ path: "static/css/app.css" });
  await page.addScriptTag({ path: "static/js/tables.js" });
  assert.equal(await page.locator("#ignore button").count(), 0);
  assert.equal(await page.getByRole("searchbox").count(), 0);
  assert.equal(await page.getByRole("button", { name: "Sort by Actions" }).count(), 0);

  const body = page.locator("#audit-log-body");
  await body.evaluate(tbody => {
    tbody.innerHTML = Array.from({ length: 32 }, (_, i) =>
      `<tr><td data-sort-value="${32 - i}">Event ${i}</td><td>192.0.2.${i + 1}</td>
        <td>${i === 0 ? "1 GiB" : i * 10 + " MiB"}</td><td><button>Resolve</button></td></tr>`).join("");
    tbody.querySelector("button").addEventListener("click", () => { tbody.dataset.resolved = "1"; });
  });
  const rows = body.locator("tr:visible");
  const first = () => rows.first().locator("td").first().textContent();
  const filter = page.getByRole("searchbox", { name: "Filter loaded rows in Activity" });
  await filter.waitFor();
  assert.equal(await rows.count(), 25);
  const next = page.getByRole("button", { name: "Next" });
  await next.click();
  assert.equal(await rows.count(), 7);
  assert.equal(await next.isDisabled(), true);
  await page.getByRole("button", { name: "Previous" }).click();
  await page.getByRole("combobox").selectOption("10");
  assert.equal(await rows.count(), 10);
  await page.getByRole("button", { name: "Sort by Time" }).press("Enter");
  assert.equal(await first(), "Event 31");
  assert.equal(await page.locator("th[aria-sort]").getAttribute("aria-sort"), "ascending");
  await page.getByRole("button", { name: "Sort by Source IP" }).press("Space");
  assert.equal(await rows.nth(1).locator("td").first().textContent(), "Event 1");
  const sort = page.getByRole("button", { name: "Sort by Size" });
  await sort.click();
  assert.equal(await first(), "Event 1");
  await sort.click();
  assert.equal(await first(), "Event 0");
  assert.equal(await page.locator("th[aria-sort]").getAttribute("aria-sort"), "descending");
  await rows.first().getByRole("button").click();
  assert.equal(await body.getAttribute("data-resolved"), "1");

  await page.setViewportSize({ width: 360, height: 760 });
  await filter.fill("event 29");
  assert.equal(await rows.count(), 1);
  await filter.fill("nothing matches");
  assert.equal(await rows.count(), 0);
  assert.equal(await page.getByRole("status").textContent(), "No matching rows");
  await filter.fill("");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await next.click();
  await body.evaluate(tbody => { tbody.innerHTML = "<tr><td>Latest</td><td>—</td><td>—</td><td></td></tr>"; });
  assert.equal(await first(), "Latest");
  assert.equal(await filter.count(), 0);
  await body.evaluate(tbody => {
    tbody.innerHTML = `<tr><td>Higher</td><td>2001:db8::a</td><td></td><td></td></tr>
      <tr><td>Lower</td><td>2001:db8:0:0:0:0:0:9</td><td></td><td></td></tr>`;
  });
  await page.getByRole("button", { name: "Sort by Source IP" }).click();
  assert.equal(await first(), "Lower");
  await page.locator("#interfaces").evaluate(el => {
    el.innerHTML = '<table class="data-table"><thead><tr><th>Device</th></tr></thead><tbody><tr><td>eth0</td></tr></tbody></table>';
  });
  await page.getByRole("button", { name: "Sort by Device" }).waitFor();
  await page.locator("#interfaces table").evaluate(table => table.remove());
  assert.equal(await page.locator("#interfaces [role=group]").count(), 0);
  assert.deepEqual(errors, []);
  console.log("Table sorting, paging, filtering, action handlers, dynamic updates, opt-outs and mobile layout passed.");
} finally {
  await browser.close();
}
