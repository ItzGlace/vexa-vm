/** Exercise the real wizard and assets without writing to a node or creating a VM. */
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { chromium } from "playwright-core";

const template = readFileSync("templates/vm_create.html", "utf8");
const block = name => template.split("{% block " + name + " %}")[1].split("{% endblock " + name + " %}")[0];
const wizard = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="fixture"><link rel="stylesheet" href="/static/css/app.css">
${block("head")}</head><body data-page="vm-create"><main>${block("content")}</main>
<script src="/static/js/app.js" defer></script>${block("scripts")}</body></html>`.replaceAll("{{ asset_version }}", "test");

const host = {
  max_vcpus: 12, cpu_models: ["host-passthrough", "host-model"],
  online_cpus: [0,1,2,3], nested_feature: "vmx", numa_nodes: [0,1],
  uefi: true, tpm2: false, secure_boot: true, hyperv: true,
  hugepages_free_mib: 1024, iothreads: true, max_disk_queues: 4,
  disk_multiqueue: true, ssd: true, mock: true,
};
const responses = {
  "/host": {available_vcpus: 10, available_memory_bytes: 8192 * 1024 ** 2, storage_free_bytes: 64 * 1024 ** 3},
  "/hardware/capabilities": host,
  "/network/interface-options": {bridges: [], private_networks: [], max_queues: 4, models:["virtio"]},
  "/network/addresses": {items:[{address:"192.0.2.51",family:"ipv4",scope:"public",status:"free"}]},
  "/network/pools": {items:[]},
  "/settings": {settings:{network:{default_traffic_quota_bytes: 21 * 1024 ** 3}}},
  "/provisioning/templates": {templates:[]},
  "/applications": {items:[]},
  "/isos": {items:[
    {id:"debian", name:"Debian", os_family:"debian", supports_cloud_init:true, provisioning_mode:"automatic", available:true},
    {id:"win", name:"Windows 11", os_family:"windows", provisioning_mode:"manual", available:true},
  ]},
};

const executablePath = [process.env.CHROME_PATH, "/usr/bin/google-chrome", "/usr/bin/chromium",
  "C:/Program Files/Google/Chrome/Application/chrome.exe"].find(path => path && existsSync(path));
const browser = await chromium.launch({ executablePath, headless:true });
try {
  for (const width of [1366,390]) {
    const page = await browser.newPage({viewport:{width,height:880}, hasTouch: width < 600});
    const failures = [], requests = [];
    page.setDefaultTimeout(5000);
    page.on("pageerror", e => failures.push(e.message));
    await page.route("**/*", async route => {
      const request = route.request();
      const {pathname} = new URL(request.url());
      if (pathname === "/vms/create") return route.fulfill({contentType:"text/html",body:wizard});
      if (/^\/static\/images\/os\/[a-z]+\.svg$/.test(pathname)) return route.fulfill({path:pathname.slice(1)});
      if (/^\/static\/(js|css)\/[a-z.-]+$/.test(pathname)) return route.fulfill({path:pathname.slice(1)});
      if (request.method() === "POST") {
        requests.push({body:request.postDataJSON(), csrf:request.headers()["x-csrf-token"], pathname});
        return route.fulfill({status:409,json:{error:{message:"Name already reserved"}}});
      }
      return route.fulfill({json:responses[pathname.slice("/api/v1".length)] || {}});
    });
    await page.goto("http://builder.test/vms/create");
    await page.waitForSelector("#hardware-cpu_model",{state:"attached"});
    assert.deepEqual(failures, []);
    assert.ok(!await page.isVisible("#create-inline-error"));
    const go = async step => {
      await page.click('[data-go-step="' + step + '"]');
      await page.waitForSelector('[data-create-step="' + step + '"]');
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "overflow step " + step);
    };
    await page.fill("#create-name","test-node");
    await page.click('[data-go-step="6"]');
    assert.equal(await page.getAttribute("#vm-create-form","data-step"),"5","must not bypass guest validation");
    await go(2);
    assert.deepEqual(await page.locator(".builder-image img").evaluateAll(async logos => {
      await Promise.all(logos.map(logo => logo.decode()));
      return logos.map(logo => logo.dataset.osLogo);
    }), ["debian", "windows"]);
    await page.fill("#image-search", "Windows");
    assert.equal(await page.inputValue("input[name=image_id]:checked"),"debian", "filter never switches the image");
    assert.equal(await page.locator(".builder-image:visible").count(),1);
    await page.fill("#image-search","");
    assert.equal(await page.isDisabled("#hardware-secure_boot"),true);
    await page.selectOption("[name=firmware]", "uefi");
    await page.check("#hardware-secure_boot");
    assert.equal(await page.isDisabled("#hardware-tpm2"),true);
    await go(3);
    await page.fill("#create-cpu","4");
    await page.click("details:has(#hardware-sockets) summary");
    await page.fill("#hardware-sockets","1");
    await page.fill("#hardware-threads","2");
    await page.click("#create-next");
    assert.match(await page.innerText("#create-inline-error"),/topology/);
    await page.fill("#hardware-cores","2");
    await page.fill("#hardware-pins", "0,1,2,3");
    await page.click("details:has(#hardware-disk_queues) summary");
    await page.fill("#hardware-disk_queues", "4");
    await go(4);
    assert.equal(await page.inputValue("[name=traffic_quota_gb]"),"");
    if (width < 600) await page.fill("[name=traffic_quota_gb]","0");
    await go(5);
    const password = "test-password-for-wizard";
    await page.fill("#create-password",password);
    await go(6);
    const review = await page.innerText("#create-review");
    assert.ok(!review.includes(password));
    assert.match(review,/Secure Boot/);
    assert.equal(requests.length,0);
    await page.click("#create-submit");
    await page.waitForSelector("#create-validation-summary");
    assert.match(await page.innerText("#create-validation-summary"),/Name already reserved/);
    assert.equal(requests.length,1);
    const {body,pathname,csrf} = requests[0];
    assert.equal(pathname,"/api/v1/vms");
    assert.equal(csrf,"fixture");
    assert.equal(body.traffic_limit_bytes,width < 600 ? 0 : undefined);
    assert.deepEqual(body.ip_addresses,["192.0.2.51"]);
    assert.equal(body.hardware.secure_boot,true);
    assert.equal(body.hardware.cores,2);
    assert.deepEqual(body.hardware.pins,[0,1,2,3]);
    assert.equal(body.hardware.disk_queues,4);
    assert.deepEqual(failures, []);
    await page.close();
  }
  console.log("Creation wizard desktop and mobile validation, hardware, quota, confirmation and submission checks passed");
} finally { await browser.close(); }
