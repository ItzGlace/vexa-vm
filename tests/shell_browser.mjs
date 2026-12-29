import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const read = (file) => readFileSync(file, "utf8");
const blocks = /{% block (\w+) %}([\s\S]*?){% endblock \1 %}/g;
const render = (name, overrides) => read("templates/" + name + ".html")
  .replace(blocks, (_, key, value) => overrides[key] ?? value)
  .replaceAll("{{ asset_version }}", "test");
const docs = render("base", { page_id: "docs", breadcrumb: "API documentation" });
const login = render("public_base", Object.fromEntries(Array.from(
  read("templates/login.html").matchAll(blocks), ([, key, value]) => [key, value],
)));
const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH }
  : { channel: "chrome" });
try {
  const page = await browser.newPage({ colorScheme: "light" });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/*", route => {
    const path = new URL(route.request().url()).pathname;
    if (/^\/static\/(js|images|css)\/[\w.-]+$/.test(path)) return route.fulfill({ path: path.slice(1) });
    if (path === "/docs" || path === "/login") return route.fulfill({ contentType: "text/html", body: path === "/login" ? login : docs });
    if (path === "/api/v1/vms") return route.fulfill({ json: { items: [
      { id: "test-1", name: "test <b>guest</b>", public_ip: "192.0.2.45", state: "running" }
    ] } });
    if (path === "/api/v1/auth/login") return route.fulfill({ status: 401, json: { message: "Credentials rejected" } });
    return route.fulfill({ json: {} });
  });
  await page.goto("http://shell.test/login");
  await page.fill("#login-username", "user");
  await page.fill("#login-password", "example");
  await page.click("[data-toggle-input]");
  assert.equal(await page.getAttribute("#login-password", "type"), "text");
  await page.click("#login-form button[type=submit]");
  await page.waitForSelector("#login-error:visible");
  await page.click("[data-theme-toggle]");
  assert.equal(await page.getAttribute("html", "data-theme"), "dark");

  await page.goto("http://shell.test/docs");
  assert.equal(await page.getAttribute("html", "data-theme"), "dark");
  assert.equal(await page.getAttribute("[data-nav=docs]", "aria-current"), "page");
  const width = async () => (await page.locator("#sidebar").boundingBox()).width;
  const before = await width();
  await page.click("[data-collapse-sidebar]");
  assert.ok(await width() < before / 2);
  await page.reload();
  assert.ok(await width() < before / 2);
  await page.click("[data-collapse-sidebar]");
  await page.keyboard.press("Control+k");
  await page.fill("#command-input", "192.0.2");
  const result = page.locator("#command-results a");
  await result.waitFor();
  assert.equal(await result.getAttribute("href"), "/vms/test-1");
  assert.equal(await result.locator("b").count(), 0, "User content must be text");
  await page.keyboard.press("ArrowDown");
  assert.ok(await result.evaluate(link => document.activeElement === link));
  await page.keyboard.press("Escape");
  await page.waitForSelector("#command-dialog", { state: "hidden" });

  // Native dialogs retain returnValue across showModal calls, even on Escape.
  for (const approve of [true, false]) {
    const answer = page.evaluate(() => window.VexaPanel.confirmAction({ title: "Continue?" }));
    await page.waitForSelector("#confirm-dialog[open]");
    if (approve) await page.click("#confirm-submit");
    else await page.keyboard.press("Escape");
    assert.equal(await answer, approve);
  }
  for (const viewport of [{ width: 760, height: 900 }, { width: 360, height: 740 }]) {
    await page.setViewportSize(viewport);
    await page.waitForSelector("#sidebar[inert]", { state: "attached" });
    await page.click("[data-open-sidebar]");
    await page.waitForSelector("#workspace-body[inert]", { state: "attached" });
    assert.ok(await page.isVisible("[data-nav=applications]"));
    await page.keyboard.press("Escape");
    await page.waitForSelector("#sidebar[inert]", { state: "attached" });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  }
  assert.deepEqual(errors, []);
  console.log("Login, themes, navigation, search and repeated confirmation regression passed");
} finally {
  await browser.close();
}
