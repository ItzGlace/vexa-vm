(() => {
  "use strict";
  const root = document.documentElement;
  const $ = (selector) => document.querySelector(selector);
  const read = (key) => {
    try { return localStorage.getItem(key); } catch { return null; }
  };
  const write = (key, value) => {
    try { localStorage.setItem(key, value); } catch { /* Storage may be disabled. */ }
  };

  // Apply preferences before the first stylesheet paints, including on sign-in.
  const systemDark = matchMedia("(prefers-color-scheme: dark)");
  const defaultTheme = () => systemDark.matches || location.pathname.startsWith("/vnc") ? "dark" : "light";
  let theme = read("vexa.theme");
  root.dataset.theme = ["dark", "light"].includes(theme) ? theme : defaultTheme();
  root.dataset.rail = read("vexa.rail") === "compact" ? "compact" : "full";

  function updateTheme() {
    const button = $("[data-theme-toggle]");
    if (!button) return;
    const dark = root.dataset.theme === "dark";
    button.title = dark ? "Switch to light theme" : "Switch to dark theme";
    button.setAttribute("aria-label", button.title);
    button.querySelector("svg").innerHTML = dark
      ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>'
      : '<path d="M20.5 14a9 9 0 0 1-10.5-10.5A9 9 0 1 0 20.5 14Z"/>';
  }

  function setupSidebar() {
    const collapse = $("[data-collapse-sidebar]");
    const trigger = $("[data-open-sidebar]");
    const sidebar = $("#sidebar");
    if (!collapse || !trigger || !sidebar) return;
    function updateRail() {
      const compact = root.dataset.rail === "compact";
      collapse.title = compact ? "Expand navigation" : "Collapse navigation";
      collapse.setAttribute("aria-label", collapse.title);
      collapse.setAttribute("aria-expanded", String(!compact));
    }
    updateRail();
    collapse.addEventListener("click", () => {
      root.dataset.rail = root.dataset.rail === "compact" ? "full" : "compact";
      write("vexa.rail", root.dataset.rail);
      updateRail();
    });

    const desktop = matchMedia("(min-width: 1024px)");
    const close = $("#sidebar [data-close-sidebar]");
    const expanded = () => trigger.getAttribute("aria-expanded") === "true";
    let wasOpen = false;
    function syncDrawer() {
      const open = expanded() && !desktop.matches;
      sidebar.inert = !desktop.matches && !open;
      $("#workspace-body").inert = open;
      if (open) close.focus();
      else if (wasOpen) (desktop.matches ? collapse : trigger).focus();
      wasOpen = open;
    }
    new MutationObserver(syncDrawer).observe(trigger, { attributes: true, attributeFilter: ["aria-expanded"] });
    const resize = () => {
      if (desktop.matches && expanded()) close.click();
      syncDrawer();
    };
    if (desktop.addEventListener) desktop.addEventListener("change", resize);
    else desktop.addListener(resize);
    syncDrawer();
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || $("dialog[open]")) return;
      const account = $("[data-account-trigger]");
      if (expanded()) close.click();
      else if (account?.getAttribute("aria-expanded") === "true") { account.click(); account.focus(); }
    });
    const account = $("[data-account-trigger]");
    account?.parentElement.addEventListener("focusout", (event) => {
      if (event.relatedTarget && !account.parentElement.contains(event.relatedTarget)
        && account.getAttribute("aria-expanded") === "true") account.click();
    });
  }

  function setupBreadcrumbs() {
    const current = $(".breadcrumbs [aria-current]");
    if (!current || !document.body.dataset.page.startsWith("vm-")) return;
    const parent = document.createElement("a");
    parent.href = "/vms";
    parent.textContent = "Virtual machines";
    current.before(parent);
    current.textContent = current.textContent.split(" / ").pop();
    const title = $("#vm-title");
    if (!title) return;
    const update = () => { if (title.textContent.trim()) current.textContent = title.textContent; };
    new MutationObserver(update).observe(title, { childList: true, characterData: true, subtree: true });
    update();
  }

  document.addEventListener("DOMContentLoaded", () => {
    updateTheme();
    $("[data-theme-toggle]")?.addEventListener("click", () => {
      theme = root.dataset.theme === "dark" ? "light" : "dark";
      root.dataset.theme = theme;
      write("vexa.theme", theme);
      updateTheme();
    });
    systemDark.addEventListener?.("change", () => {
      if (!theme) { root.dataset.theme = defaultTheme(); updateTheme(); }
    });
    setupSidebar();
    setupBreadcrumbs();
    const shortcut = $(".search-trigger kbd");
    if (shortcut && /Mac|iPad|iPhone/.test(navigator.platform)) shortcut.textContent = "⌘ K";
  });
})();
