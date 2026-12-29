import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { once } from "node:events";
import { createServer } from "node:http";
import { WebSocketServer } from "ws";

// Only the session endpoint and RFB peer are simulated. Serve the shipping
// templates, stylesheet, controllers and bundled noVNC in an isolated browser.
const root = fileURLToPath(new URL("../", import.meta.url));
const read = (path) => readFileSync(resolve(root, path), "utf8");
const child = read("templates/vnc.html");
const blocks = /{% block (\w+) %}([\s\S]*?){% endblock \1 %}/g;
const overrides = new Map(Array.from(child.matchAll(blocks), ([, name, body]) => [name, body]));
const html = read("templates/public_base.html")
  .replace(blocks, (_, name, body) => overrides.get(name) ?? body)
  .replaceAll("{{ asset_version }}", "test");
assert.doesNotMatch(html, /{%|{{/, "Unexpected unrendered template expression");
const chrome = [
  process.env.CHROME_PATH, process.env.CHROME_BIN,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
].find((path) => path && existsSync(path));
const browser = await chromium.launch({ executablePath: chrome, headless: true });

const width = 640;
const height = 400;
const init = Buffer.from([
  0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0,
  0, 0, 0, 4, ...Buffer.from("mock"),
]);
init.writeUInt16BE(width, 0);
init.writeUInt16BE(height, 2);
// One uncompressed, uniformly coloured rectangle. A correctly sized but blank
// canvas must fail too, so sample a pixel after every layout transition.
const update = Buffer.alloc(16 + width * height * 4);
update.writeUInt16BE(1, 2);
update.writeUInt16BE(width, 8);
update.writeUInt16BE(height, 10);
update.fill(Buffer.from([15, 113, 105, 255]), 16);

function emulateRfb(ws, guest) {
  guest.connections++;
  guest.peer = ws;
  let step = 0;
  let sent = false;
  ws.on("message", (message) => {
    const bytes = Buffer.from(message);
    if (step++ === 0) {
      assert.equal(bytes.toString(), "RFB 003.008\n");
      ws.send(Buffer.from([1, 1]));
    } else if (step === 2) {
      assert.equal(bytes[0], 1);
      ws.send(Buffer.alloc(4));
    } else if (step === 3) {
      ws.send(init);
    } else if (bytes[0] === 3 && !sent) {
      sent = true;
      ws.send(update);
    } else if (bytes[0] === 4 && bytes[1] === 1) {
      guest.keys.push(bytes.readUInt32BE(4));
    } else if (bytes[0] === 6) {
      guest.clipboard = bytes.subarray(8).toString("latin1");
    }
  });
  ws.send(Buffer.from("RFB 003.008\n"));
}

async function checkDisplay(page, state) {
  await page.waitForFunction(({ width, height }) => {
    const screen = document.querySelector("#vnc-screen");
    const canvas = screen.querySelector("canvas");
    if (!canvas || canvas.width !== width || canvas.height !== height) return false;
    const box = screen.getBoundingClientRect();
    const frame = canvas.getBoundingClientRect();
    const ratio = Math.min(box.width / width, box.height / height);
    return box.height > 100 && box.width > 250
      && box.bottom <= window.innerHeight + 1 && box.right <= window.innerWidth + 1
      && Math.abs(frame.width - width * ratio) < 2 && Math.abs(frame.height - height * ratio) < 2
      && document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === canvas
      && canvas.getContext("2d").getImageData(0, 0, 1, 1).data.join() === "15,113,105,255";
  }, { width, height }, { timeout: 5000 }).catch(async (error) => {
    const info = await page.evaluate(() => ({
      status: document.querySelector("#vnc-status")?.textContent,
      message: document.querySelector("#vnc-overlay-message")?.textContent,
      box: document.querySelector("#vnc-screen")?.getBoundingClientRect().toJSON(),
      canvas: document.querySelector("canvas")?.getBoundingClientRect().toJSON(),
    }));
    throw new Error(state + ": " + JSON.stringify(info), { cause: error });
  });
}

async function run(mobile) {
  const viewport = mobile ? { width: 390, height: 844 } : { width: 1366, height: 768 };
  const page = await browser.newPage({ viewport, isMobile: mobile, hasTouch: mobile });
  const errors = [];
  const guest = { keys: [], clipboard: "", connections: 0 };
  page.setDefaultTimeout(5000);
  page.on("pageerror", (error) => errors.push(error.message));
  // Use the browser's native WebSocket. noVNC introspects the native prototype.
  let expires = Math.floor(Date.now() / 1000) + 600;
  let reject = false;
  const http = createServer((request, response) => {
    const url = new URL(request.url, origin);
    if (url.pathname === "/vnc/session") {
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return response.end(html);
    }
    if (url.pathname === "/api/public/vnc-session") {
      response.writeHead(200, { "Content-Type": "application/json" });
      return response.end(JSON.stringify({ websocket_url: "/ws/vnc", vm_name: "lab-01", expires_at: expires }));
    }
    if (/^\/static\/[\w/.-]+$/.test(url.pathname) && !url.pathname.includes("..")) {
      const path = resolve(root, "." + url.pathname);
      const mime = { js: "text/javascript", css: "text/css", svg: "image/svg+xml", png: "image/png" };
      const type = mime[path.split(".").at(-1)];
      if (type && existsSync(path)) {
        response.writeHead(200, { "Content-Type": type });
        return response.end(readFileSync(path));
      }
    }
    response.writeHead(404);
    response.end();
  });
  const server = new WebSocketServer({ server: http, path: "/ws/vnc", maxPayload: 65536 });
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  const origin = "http://127.0.0.1:" + http.address().port;
  await page.route("**/*", (route) => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  server.on("connection", (ws, request) => {
    if (reject || request.headers.origin !== origin) ws.close(1011);
    else emulateRfb(ws, guest);
  });

  const tools = page.locator("[data-vnc-tools]");
  const button = (name) => page.locator("[data-vnc-" + name + "]");
  try {
    await page.goto(origin + "/vnc/session");
    // No toolbar interaction before this assertion. This is the original regression.
    assert.equal(await page.locator("#vnc-tools").isVisible(), false);
    await checkDisplay(page, "initial connection");
    const initial = await page.locator("#vnc-screen").boundingBox();
    assert.ok(initial.height > viewport.height * 0.75);
    assert.equal(await page.evaluate(() => document.activeElement.tagName), "CANVAS");
    const screenshot = async (view) => {
      if (process.env.VEXA_SCREENSHOTS) {
        const name = "console-" + (mobile ? "mobile-" : "desktop-") + view + ".png";
        await page.screenshot({ path: resolve(process.env.VEXA_SCREENSHOTS, name) });
      }
    };
    assert.equal(await page.locator("header button").evaluateAll((buttons) =>
      buttons.every((button) => button.scrollWidth <= button.clientWidth + 1)), true, "Toolbar text must fit");
    await screenshot("connected");
    await page.keyboard.press("a");
    await tools.click();
    await checkDisplay(page, "opening tools");
    assert.equal(await page.locator("#vnc-mobile-input").isVisible(), false);
    await screenshot("tools");
    assert.equal(await tools.getAttribute("aria-expanded"), "true");
    assert.ok((await page.locator("#vnc-screen").boundingBox()).height < initial.height);

    await page.locator("#vnc-clipboard-send").fill("Hi");
    await button("send-clipboard").click();
    await button("type").click();
    await button("mobile-keyboard").click();
    await page.locator("#vnc-mobile-input").fill("z");
    await page.locator('[data-vnc-key="65307"]').click();
    guest.peer.send(Buffer.from([3, 0, 0, 0, 0, 0, 0, 2, 79, 75]));
    await page.waitForFunction(() => document.querySelector("#vnc-clipboard-received").value === "OK");
    assert.equal(guest.clipboard, "Hi");
    for (const code of [97, 72, 105, 122, 65307]) assert.ok(guest.keys.includes(code), "Expected keysym " + code);
    await tools.click();
    await checkDisplay(page, "closing tools");
    assert.equal(await tools.getAttribute("aria-expanded"), "false");
    assert.equal((await page.locator("#vnc-screen").boundingBox()).height, initial.height);

    await button("fit").click();
    await page.waitForFunction(() => document.querySelector("canvas").getBoundingClientRect().width === 640);
    await button("fit").click();
    await checkDisplay(page, "restoring fit");
    await page.setViewportSize(mobile ? { width: 844, height: 390 } : { width: 1024, height: 680 });
    await checkDisplay(page, "resize or rotate");
    await tools.click();
    await checkDisplay(page, "tools in landscape");
    await tools.click();
    await page.setViewportSize(viewport);
    await checkDisplay(page, "restore orientation");
    if (!mobile) {
      await button("fullscreen").click();
      await page.waitForFunction(() => !!document.fullscreenElement);
      await checkDisplay(page, "fullscreen");
      await button("fullscreen").click();
      await page.waitForFunction(() => !document.fullscreenElement);
      await checkDisplay(page, "leave fullscreen");
    }
    assert.equal(guest.connections, 1, "layout transitions must not reconnect");
    await button("disconnect").click();
    await page.getByText("Console disconnected", { exact: true }).waitFor();
    await screenshot("disconnected");
    assert.equal(await page.locator("#vnc-clipboard-send").inputValue(), "");
    assert.equal(await page.locator("#vnc-clipboard-received").inputValue(), "");
    await page.locator("#vnc-overlay-action").click();
    await checkDisplay(page, "reconnect");
    assert.equal(guest.connections, 2);
    guest.peer.close(1011);
    await page.getByText("Connection lost", { exact: true }).first().waitFor();
    reject = true;
    await page.locator("#vnc-overlay-action").click();
    await page.getByText("Connection failed", { exact: true }).first().waitFor();
    expires = Math.floor(Date.now() / 1000) - 1;
    await page.reload();
    await page.getByText("Session expired", { exact: true }).waitFor();
    assert.equal(await button("reconnect").isDisabled(), true);
    assert.equal(await page.locator("#vnc-overlay-action").isVisible(), false);
    assert.deepEqual(errors, []);
    console.log((mobile ? "Mobile" : "Desktop") + " noVNC framebuffer, controls, input, reconnect and expiry passed");
  } finally {
    await page.close();
    for (const client of server.clients) client.terminate();
    server.close();
    http.close();
  }
}

try {
  await run(false);
  await run(true);
} finally { await browser.close(); }
