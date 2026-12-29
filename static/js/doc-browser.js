// Keep the section index, mobile picker and filtered routes in sync with initDocs.
document.addEventListener("DOMContentLoaded", () => {
  "use strict";
  const input = document.querySelector("#docs-search");
  const jump = document.querySelector("#docs-jump");
  const output = document.querySelector("#docs-results");
  if (!input || !jump || !output) return;
  const entries = [...document.querySelectorAll(".docs-tools nav a")].map(link => {
    const section = document.getElementById(link.hash.slice(1));
    const routes = [...section.querySelectorAll(".docs-list > div")];
    const text = section.textContent.toLowerCase();
    return { link, section, routes, text };
  });
  let matches = entries;
  let current;
  function markActive(entry) {
    if (!entry) return;
    jump.value = entry.link.hash;
    if (entry === current) return;
    current?.link.removeAttribute("aria-current");
    current = entry;
    entry.link.setAttribute("aria-current", "location");
    const nav = entry.link.parentElement;
    const bounds = nav.getBoundingClientRect();
    const rect = entry.link.getBoundingClientRect();
    if (rect.bottom > bounds.bottom) nav.scrollTop += rect.bottom - bounds.bottom + 6;
    if (rect.top < bounds.top) nav.scrollTop -= bounds.top - rect.top + 6;
  }
  const sync = () => {
    const position = window.matchMedia("(max-width:920px)").matches ? 152 : 90;
    const atEnd = window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 2;
    const visible = matches.filter(({ section }) => section.getBoundingClientRect().top <= position);
    markActive((atEnd ? matches.at(-1) : visible.at(-1)) || matches[0]);
  };
  function filter() {
    const query = input.value.trim().toLowerCase();
    matches = entries.filter(({ section, link, routes, text }) => {
      const show = !query || text.includes(query) || link.textContent.toLowerCase().includes(query);
      section.classList.toggle("hidden", !show);
      link.hidden = !show;
      // Keep the complete route list when a topic or introductory text matches.
      const matching = query ? routes.filter(row => row.textContent.toLowerCase().includes(query)) : [];
      routes.forEach(row => { row.hidden = Boolean(matching.length && !matching.includes(row)); });
      return show;
    });
    document.getElementById("docs-no-results").classList.toggle("hidden", matches.length > 0);
    output.textContent = query ? matches.length + (matches.length === 1 ? " section" : " sections") : "";
    jump.replaceChildren(...matches.map(({ link }) => new Option(link.textContent, link.hash)));
    jump.disabled = !matches.length;
    sync();
  }
  function visit(entry) {
    if (!entry) return;
    location.hash = entry.link.hash;
    entry.section.focus({ preventScroll: true });
    entry.section.scrollIntoView({ block: "start" });
  }
  input.addEventListener("input", () => {
    filter();
    if (input.getBoundingClientRect().top < 85) {
      document.querySelector(".docs-layout").scrollIntoView({ block: "start" });
    }
  });
  input.addEventListener("keydown", event => {
    if (event.key === "Enter") {
      event.preventDefault();
      visit(matches[0]);
    }
  });
  document.querySelector("[data-clear-docs]").addEventListener("click", () => {
    input.value = "";
    input.dispatchEvent(new Event("input"));
    input.focus();
  });
  jump.addEventListener("change", () => visit(matches.find(({ link }) => link.hash === jump.value)));
  window.addEventListener("hashchange", () => {
    const entry = entries.find(({ link }) => link.hash === location.hash);
    if (entry && entry.link.hidden) {
      input.value = "";
      filter();
      entry.section.scrollIntoView({ block: "start" });
    }
  });
  window.addEventListener("scroll", sync, { passive: true });
  window.addEventListener("resize", sync);
  filter();
  input.closest(".docs-tools").dataset.interactive = "";
});
