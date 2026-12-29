import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const browser = await chromium.launch(process.env.CHROME_PATH
  ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 375, height: 740 } });
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  const dialog = readFileSync("templates/base.html", "utf8").match(/<dialog id="confirm-dialog"[\s\S]*?<\/dialog>/)[0];
  const templatePath = "/api/v1/provisioning/templates";
  const statusPath = "/api/v1/vms/test-vm/provisioning";
  const writes = [];
  let template, blocked = false;
  await page.route("https://panel.invalid/**", route => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (req.method() !== "GET") {
      assert.equal(req.headers()["x-csrf-token"], "test-token");
      writes.push([req.method(), path, req.postDataJSON()]);
    }
    if (path.startsWith(templatePath)) {
      if (blocked) return route.fulfill({ status: 403, json: { error: { message: "Forbidden" } } });
      if (req.method() === "POST") {
        template = req.postDataJSON();
        return route.fulfill({ json: { id: "t1" } });
      }
      if (req.method() === "DELETE") return route.fulfill({ json: { deleted: true } });
      return route.fulfill({ json: path === templatePath ? { templates: [] } : template });
    }
    if (path.startsWith(statusPath)) {
      const status = path.endsWith("/probe") ? "failed" : path.endsWith("/retry") ? "running" : "seeded";
      return route.fulfill({ json: { status, has_script: true, platform: "linux", retryable: status === "failed", events: [{ at: 100, status }] } });
    }
    return route.fulfill({ contentType: "text/html", body:
      '<meta name="csrf-token" content="test-token"><form><div id="' + (path === "/vms/create" ? "create" : "detail")
      + '-provisioning"></div></form>' + dialog });
  });
  async function open(path = "/vms/create") {
    await page.goto("https://panel.invalid" + path);
    await page.addStyleTag({ path: "static/css/app.css" });
    await page.addStyleTag({ path: "static/css/create.css" });
    for (const name of ["app", "provision"]) await page.addScriptTag({ path: "static/js/" + name + ".js" });
  }
  const image = { id: "deb", os_family: "debian", supports_cloud_init: true, metadata: { format: "qcow2" } };
  const setImage = v => page.evaluate(v => window.VexaProvision.setImage(v), v);
  const read = () => page.evaluate(() => window.VexaProvision.read());
  await open();
  await setImage(image);
  await page.locator("#prov-enable").waitFor();
  assert.equal(await read(), null);
  await page.locator("#prov-enable").check();
  await assert.rejects(read(), /at least one/);
  await page.locator("#prov-packages").fill("curl, curl, jq");
  await page.locator("#prov-script-group summary").click();
  await page.locator("#prov-script").fill("echo hidden-value");
  await page.locator("#prov-variables").fill('{"TOKEN":"secret-input"}');
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.locator("#prov-data-group summary").click();
  await page.locator("#prov-user_data").fill('{"runcmd":["replaced"]}');
  await assert.rejects(read(), /cloud-config keys/);
  await page.locator("#prov-user_data").fill("");
  await page.locator("#prov-data-group summary").click();
  await page.locator("#prov-timeout").fill("0");
  await assert.rejects(read(), /timeout/);
  await page.locator("#prov-timeout").fill("120");
  assert.deepEqual(await read(), { platform: "linux", packages: ["curl", "jq"], script: "echo hidden-value", variables: { TOKEN: "secret-input" }, timeout_seconds: 120 });
  assert.doesNotMatch(await page.evaluate(() => window.VexaProvision.summary()), /hidden-value|secret-input/);
  assert.equal(await page.evaluate(() => [...new FormData(document.querySelector("form"))].length), 0);
  await page.locator("#prov-name").fill("Web setup");
  await page.locator("#prov-save").click();
  await page.keyboard.press("Escape");
  assert.equal(writes.length, 0);
  await page.locator("#prov-save").click();
  await page.locator("#confirm-submit").click();
  await page.getByText("Private template saved.").waitFor();
  assert.equal(template.plan.script, "echo hidden-value");
  await page.locator("#prov-script").fill("changed");
  await page.locator("#prov-load").click();
  await page.locator("#confirm-submit").click();
  await page.getByText(/Template loaded/).waitFor();
  assert.equal((await read()).script, "echo hidden-value");
  await page.locator("#prov-delete").click();
  await page.locator("#confirm-submit").click();
  await page.getByText("Template deleted.").waitFor();
  assert.deepEqual(writes.at(-1).slice(0, 2), ["DELETE", templatePath + "/t1"]);
  assert.equal(await page.evaluate(() => localStorage.length), 0);
  await setImage({ ...image, id: "manual", install_mode: "manual" });
  assert.equal(await read(), null);
  assert.equal(await page.locator("#prov-script").count(), 0);
  await setImage({ ...image, id: "win", os_family: "windows", metadata: { guest_tools_provisioner: "cloudbase-init-nocloud" } });
  assert.equal(await read(), null);
  await page.locator("#prov-enable").check();
  assert.equal(await page.locator("#prov-packages").count(), 0);
  await page.locator("#prov-script-group summary").click();
  assert.equal(await page.locator("#prov-script").inputValue(), "");
  await page.locator("#prov-script").fill("Write-Output test");
  assert.equal((await read()).platform, "windows");
  await open("/vms/test-vm");
  await page.getByText("Seed attached", { exact: true }).first().waitFor();
  await page.getByText("Check guest status").click();
  await page.getByText("Retry script").click();
  assert.equal(writes.at(-1)[1], statusPath + "/probe");
  await page.locator("#confirm-submit").click();
  await page.getByText("Script running", { exact: true }).first().waitFor();
  assert.deepEqual(writes.at(-1), ["POST", statusPath + "/retry", { confirm: true }]);
  blocked = true;
  await open();
  await setImage(image);
  await page.getByText(/requires an administrator/).waitFor();
  assert.equal(await read(), null);
  assert.deepEqual(errors, []);
  console.log("Provisioning controls, redaction, CSRF, templates, guest script probe and explicit retries passed.");
} finally {
  await browser.close();
}
