import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const browser = await chromium.launch(process.env.CHROME_PATH ?
  { executablePath: process.env.CHROME_PATH } : { channel: "chrome" });
try {
  const page = await browser.newPage({ viewport: { width: 375, height: 812 } });
  const errors = [];
  page.setDefaultTimeout(5000);
  page.on("pageerror", err => errors.push(err.message));
  await page.setContent('<form><input name="bridge" value="br0"><datalist id="create-bridges"></datalist>' +
    '<input name="vcpus" value="4"><input name="port_limit_mbps" value="100">' +
    '<input name="autostart" type="checkbox" checked><div id="create-interfaces"></div>' +
    '</form><div id="vm-interfaces-diagnostics"></div>');
  await page.addStyleTag({ path: "static/css/app.css" });
  await page.evaluate(() => {
    window.VexaPanel = {
      async api(url) {
        if (url === "/api/v1/network/interface-options") return {
          bridges: [{ name: "br0", vlan: true, mtu: 1500 }], private_networks: ["vexa-private-test"],
          models: ["virtio", "rtl8139"], max_queues: 3, simulated: true,
        };
        if (url === "/api/v1/vms/x%2Fy/interfaces") return {
          active: true, simulated: true, interfaces: [{
            source: "<img src=x>", mac: "52:54:00:12:34:56", target: "vp1",
            model: "virtio", queues: 2, link_up: true, rx_bytes: 1000, tx_bytes: 512,
          }],
        };
        throw Object.assign(new Error("Forbidden"), { status: 403 });
      },
    };
  });
  await page.addScriptTag({ path: "static/js/interfaces.js" });
  const read = () => page.evaluate(() => window.VexaInterfaces.read());
  await page.locator("#nic-queues").fill("4");
  await assert.rejects(read, /whole number/);
  await page.locator("#nic-queues").fill("2");
  await page.locator("#nic-model").selectOption("rtl8139");
  assert.equal(await page.locator("#nic-queues").isDisabled(), true);
  assert.deepEqual(await read(), { model: "rtl8139" });
  await page.locator("#nic-model").selectOption("virtio");
  await page.locator("#nic-vlan").fill("24");
  await page.locator("#nic-mtu").fill("1600");
  await assert.rejects(read, /whole number/);
  await page.locator("#nic-mtu").fill("1450");
  await page.locator("#nic-upload_mbps").fill("101");
  await assert.rejects(read, /whole number/);
  await page.locator("#nic-upload_mbps").fill("15");
  await page.getByRole("button", { name: "Add adapter" }).click();
  await page.getByLabel("Private IPv4").fill("203.0.113.1");
  await assert.rejects(read, /private IPv4/);
  await page.getByLabel("Private IPv4").fill("10.0.0.1");
  await assert.rejects(read, /Start with the node/);
  await page.locator("[name=autostart]").uncheck();
  assert.deepEqual(await read(), { model: "virtio", queues: 2, vlan: 24, mtu: 1450, upload_mbps: 15,
    private: [{ network: "vexa-private-test", address: "10.0.0.1" }] });
  await page.evaluate(() => window.VexaInterfaces.refresh("x/y"));
  const panel = page.locator("#vm-interfaces-diagnostics");
  assert.match(await panel.textContent(), /<img src=x>/);
  assert.equal(await panel.locator("img").count(), 0);
  await page.evaluate(() => window.VexaInterfaces.refresh("denied"));
  assert.match(await panel.textContent(), /permission/);
  assert.equal(await page.locator("html").evaluate(el => el.scrollWidth <= el.clientWidth), true);
  assert.deepEqual(errors, []);
  console.log("NIC capabilities, isolation, limits and diagnostics passed in mobile Chrome");
} finally {
  await browser.close();
}
