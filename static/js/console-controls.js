(function (root) {
  "use strict";

  function textKeys(text) {
    if (typeof text !== "string" || [...text].length > 2000) throw new Error("Send at most 2,000 characters at a time.");
    return [...text.replace(/\r\n/g, "\n")].map((char) => {
      const code = char.codePointAt(0);
      if (code === 10 || code === 13) return 0xff0d;
      if (code === 9) return 0xff09;
      if (code < 32 || code === 127) throw new Error("Text contains unsupported control characters.");
      return code <= 255 ? code : 0x01000000 | code;
    });
  }

  function socketUrl(endpoint, origin) {
    // Some mobile WebSocket implementations require an absolute ws(s) URL.
    const expected = new URL("/ws/vnc", origin);
    expected.protocol = expected.protocol === "https:" ? "wss:" : "ws:";
    if (new URL(endpoint, expected).href !== expected.href) throw new Error("Unexpected console endpoint.");
    return expected.href;
  }
  if (typeof module !== "undefined") module.exports = { textKeys, socketUrl };

  const byId = (id) => document.getElementById("vnc-" + id);
  const control = (name) => document.querySelector("[data-vnc-" + name + "]");
  const message = (text) => { byId("input-status").textContent = text; };
  const focus = (client) => client?.focus({ preventScroll: true });

  function overlay(status, title, explanation, retry = false, requestId = "", loading = false) {
    byId("status").textContent = status;
    byId("status-dot").className = "h-2 w-2 rounded-full " + (loading ? "bg-amber-500" : "bg-rose-500");
    byId("overlay").classList.remove("hidden");
    byId("overlay-title").textContent = title;
    byId("overlay-message").textContent = explanation;
    byId("request-id").textContent = requestId ? "Request " + requestId : "";
    byId("overlay-action").classList.toggle("hidden", !retry);
    control("reconnect").disabled = !retry;
    control("disconnect").disabled = !loading;
    for (const name of ["tools", "fit", "cad"]) control(name).disabled = true;
  }

  function setupViewport() {
    const main = document.getElementById("main-content");
    const viewport = window.visualViewport;
    const fullscreen = control("fullscreen");
    const current = () => document.fullscreenElement || document.webkitFullscreenElement;
    const resize = () => {
      // Android and iOS keyboards can shrink only the visual viewport.
      // noVNC observes its own container and resizes the canvas after layout.
      const height = Math.round(viewport && viewport.scale === 1 ? viewport.height : window.innerHeight);
      main.style.height = height + "px";
      const available = Math.max(0, height - main.querySelector("header").offsetHeight);
      main.style.setProperty("--tools-height", Math.floor(Math.min(height * 0.4, available * 0.6)) + "px");
      fullscreen.textContent = current() ? "Exit fullscreen" : "Fullscreen";
      fullscreen.setAttribute("aria-pressed", String(Boolean(current())));
    };
    const request = main.requestFullscreen || main.webkitRequestFullscreen;
    const exit = document.exitFullscreen || document.webkitExitFullscreen;
    if (request && exit && (document.fullscreenEnabled ?? document.webkitFullscreenEnabled)) {
      fullscreen.disabled = false;
      fullscreen.onclick = async () => {
        try { await (current() ? exit.call(document) : request.call(main)); }
        catch { byId("status").textContent = "Fullscreen unavailable"; }
      };
    } else {
      fullscreen.title = "Fullscreen is unavailable in this browser.";
    }
    for (const event of ["resize", "orientationchange"]) window.addEventListener(event, resize);
    for (const event of ["fullscreenchange", "webkitfullscreenchange"]) document.addEventListener(event, resize);
    viewport?.addEventListener("resize", resize);
    resize();
  }

  function start(session, RFB) {
    const endpoint = socketUrl(session.websocket_url || session.ws_url || session.url, location.origin);
    const rawExpiry = session.expires_at ?? session.expiresAt;
    const expiry = typeof rawExpiry === "number" ? (rawExpiry < 1e12 ? rawExpiry * 1000 : rawExpiry) : Date.parse(rawExpiry);
    if (!Number.isFinite(expiry)) throw new Error("Missing console expiry.");

    const screen = byId("screen");
    const tools = byId("tools");
    const send = byId("clipboard-send");
    const received = byId("clipboard-received");
    const mobile = byId("mobile-input");
    let client = null;
    let connecting = null;
    let deadline;
    let fit = true;
    let pending = [];
    let typing = false;

    // noVNC 1.5 can skip the resize back to its original dimensions after
    // hiding the toolbar. Reapply local scaling on actual container changes.
    new ResizeObserver(() => {
      if (client && fit && screen.clientWidth && screen.clientHeight) client.scaleViewport = true;
    }).observe(screen);
    setupViewport();
    if (session.vm_name) byId("title").textContent = session.vm_name + " console";

    function scale(enabled, pan = false) {
      fit = enabled;
      client.dragViewport = pan;
      client.clipViewport = pan;
      client.scaleViewport = enabled;
      client.resizeSession = enabled;
      control("drag").setAttribute("aria-pressed", String(pan));
      control("fit").setAttribute("aria-pressed", String(fit));
      control("fit").textContent = fit ? "Fit" : "1:1";
    }

    function closeTools() {
      tools.hidden = true;
      mobile.classList.add("hidden");
      control("tools").setAttribute("aria-expanded", "false");
      control("mobile-keyboard").setAttribute("aria-expanded", "false");
    }

    function disconnect(alreadyClosed = false) {
      clearTimeout(deadline);
      const previous = client || connecting;
      client = connecting = null;
      pending = [];
      typing = false;
      received.value = send.value = mobile.value = "";
      message("");
      closeTools();
      if (!alreadyClosed) previous?.disconnect();
    }

    function tick() {
      const seconds = Math.max(0, Math.ceil((expiry - Date.now()) / 1000));
      const pad = (n) => String(n).padStart(2, "0");
      byId("countdown").textContent = pad(Math.floor(seconds / 60)) + ":" + pad(seconds % 60);
      if (seconds <= 60) byId("countdown").classList.add("!text-[var(--danger)]");
      if (seconds > 0) return true;
      clearInterval(timer);
      disconnect();
      overlay("Expired", "Session expired", "Open a new console from the server page.");
      return false;
    }

    function connect() {
      if (connecting || !tick()) return;
      disconnect();
      overlay("Connecting…", "Connecting to the guest", "Waiting for the remote display…", false, "", true);
      try {
        connecting = new RFB(screen, endpoint, {
          credentials: { password: session.ticket || session.password || "" }, shared: false,
        });
      } catch {
        overlay("Unavailable", "Console could not start", "Check browser compatibility and the console endpoint.", true);
        return;
      }
      const rfb = connecting;
      const fail = (title, reason, retry, alreadyClosed = false) => {
        if (rfb !== client && rfb !== connecting) return;
        disconnect(alreadyClosed);
        if (tick()) overlay(title, title, reason, retry);
      };
      deadline = setTimeout(() => fail("Connection timed out", "Check that the guest is running and the console relay is reachable.", true), 20000);
      rfb.addEventListener("connect", () => {
        if (connecting !== rfb || !tick()) return;
        clearTimeout(deadline);
        client = rfb;
        connecting = null;
        scale(fit);
        byId("status").textContent = "Connected";
        byId("status-dot").className = "h-2 w-2 rounded-full bg-emerald-500";
        byId("overlay").classList.add("hidden");
        for (const name of ["tools", "fit", "cad", "reconnect", "disconnect"]) control(name).disabled = false;
        focus(client);
      });
      rfb.addEventListener("disconnect", () => {
        // Manual disconnects clear client before closing. A server-side
        // close may be reported as clean even when the relay drops.
        fail(client === rfb ? "Connection lost" : "Connection failed", "Check that the guest is running, then reconnect before the session expires.", true, true);
      });
      rfb.addEventListener("securityfailure", () => fail("Console security error", "The console rejected this session. Request a new console link.", false));
      rfb.addEventListener("credentialsrequired", () => fail("Console credentials required", "The guest requested credentials unavailable to this session.", false));
      rfb.addEventListener("clipboard", (event) => {
        if (client !== rfb) return;
        received.value = String(event.detail.text || "").slice(0, 65536);
        message("Guest clipboard received. Choose Copy to device to copy it.");
      });
    }

    async function type(text) {
      if (!client) return;
      let keys;
      try { keys = textKeys(text); } catch (error) { message(error.message); return; }
      if (pending.length + keys.length > 4000) { message("Typing queue is full. Wait before sending more text."); return; }
      pending.push(...keys);
      if (typing) return;
      typing = true;
      const current = client;
      try {
        while (current === client && pending.length) {
          if (document.hidden) { pending = []; message("Typing stopped. Return to the console before sending more text."); return; }
          current.sendKey(pending.shift());
          await new Promise((resolve) => setTimeout(resolve, 12));
        }
        if (current === client) message("Text sent as keystrokes using the guest keyboard layout.");
      } finally { if (current === client) typing = false; }
    }

    control("reconnect").onclick = byId("overlay-action").onclick = connect;
    control("disconnect").onclick = () => {
      disconnect();
      if (tick()) overlay("Disconnected", "Console disconnected", "Reconnect before the session expires.", true);
    };
    control("fit").onclick = () => { scale(!fit); focus(client); };
    control("cad").onclick = () => client?.sendCtrlAltDel();
    screen.onfocus = () => focus(client);
    control("drag").onclick = () => {
      const pan = !client.dragViewport;
      scale(!pan, pan);
      message(pan ? "Actual size. Touch drag pans the view." : "Fit to window. Touch drag controls the remote pointer.");
    };
    control("tools").onclick = () => {
      if (tools.hidden) {
        tools.hidden = false;
        control("tools").setAttribute("aria-expanded", "true");
      } else {
        closeTools();
        focus(client);
      }
    };
    control("paste").onclick = async () => {
      const current = client;
      try {
        const value = await navigator.clipboard.readText();
        if (client !== current) return;
        if (value.length > 65536) { message("Paste at most 65,536 characters at a time."); return; }
        send.value = value;
        message("Device clipboard loaded. Choose Send clipboard or Type text.");
      } catch { if (client === current) message("Clipboard permission unavailable. Paste into the text box manually."); }
    };
    control("send-clipboard").onclick = () => {
      if (!client || send.value.length > 65536) return;
      client.clipboardPasteFrom(send.value);
      message("Clipboard offered to the guest. Use Type text for terminals and firmware.");
    };
    control("type").onclick = () => type(send.value);
    control("copy").onclick = async () => {
      try { await navigator.clipboard.writeText(received.value); message("Guest clipboard copied to this device."); }
      catch { received.focus(); received.select(); message("Select and copy the received text manually."); }
    };
    control("mobile-keyboard").onclick = () => {
      const hidden = mobile.classList.toggle("hidden");
      control("mobile-keyboard").setAttribute("aria-expanded", String(!hidden));
      if (!hidden) mobile.focus();
    };
    const flush = () => {
      const value = mobile.value;
      mobile.value = "";
      if (value) type(value);
    };
    mobile.addEventListener("input", (event) => { if (!event.isComposing) flush(); });
    mobile.addEventListener("compositionend", () => setTimeout(flush, 0));
    mobile.addEventListener("beforeinput", (event) => {
      if (event.inputType === "deleteContentBackward" && !event.isComposing) {
        event.preventDefault();
        client?.sendKey(0xff08);
      }
    });
    document.querySelectorAll("[data-vnc-key]").forEach((button) => {
      button.onclick = () => client?.sendKey(Number(button.dataset.vncKey));
    });
    const timer = setInterval(tick, 1000);
    connect();
  }
  root.VexaConsole = { start, overlay };
})(typeof globalThis !== "undefined" ? globalThis : window);
