// Enhance ordinary tables in place. Selection and server-side paging stay with their owners.
(() => {
  "use strict";
  const initialized = new WeakMap();
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

  function key(cell) {
    const value = (cell?.dataset.sortValue ?? cell?.textContent ?? "").trim();
    if (!value || value === "—") return null;
    // Compare IPv6 groups numerically, including addresses shortened with "::".
    if (/^[a-f\d:]+$/i.test(value) && value.includes(":")) {
      const [left, right = ""] = value.split("::");
      const groups = part => part ? part.split(":").map(n => parseInt(n, 16)) : [];
      const first = groups(left);
      const last = groups(right);
      const gap = 8 - first.length - last.length;
      if ((gap === 0 || gap > 0 && value.includes("::")) &&
          [...first, ...last].every(n => n >= 0 && n <= 65535)) {
        return [...first, ...Array(gap).fill(0), ...last].join(":");
      }
    }
    const match = value.match(/^([+-]?\d+(?:\.\d+)?)\s*(?:%|([KMGTPE]?)(i?B)(?:\/s)?)?$/i);
    if (!match) return value;
    const exponent = "KMGTPE".indexOf(match[2]?.toUpperCase() || "-") + 1;
    return Number(match[1]) * (match[3]?.length === 2 ? 1024 : 1000) ** exponent;
  }

  function enhance(table) {
    if (initialized.has(table)) {
      table.before(initialized.get(table));
      return;
    }
    if (table.closest("[data-no-enhance], [data-doc-section]") ||
        table.querySelector("#vms-table-body, thead input, thead button, thead select") ||
        table.tHead?.rows.length !== 1 || table.tBodies.length !== 1) return;

    const name = table.getAttribute("aria-label") || table.caption?.textContent.trim() ||
      table.closest("article, section")?.querySelector("h2")?.textContent.trim() || "table";
    const controls = document.createElement("div");
    initialized.set(table, controls);
    controls.setAttribute("role", "group");
    controls.setAttribute("aria-label", `${name} table controls`);
    controls.className = "sticky left-0 flex flex-wrap items-center gap-2 px-3 py-2 text-xs text-slate-500";
    controls.innerHTML = `
      <label class="min-w-0 flex-1 basis-40 sm:max-w-64">
        <span class="sr-only"></span>
        <input type="search" class="field" placeholder="Filter loaded rows" autocomplete="off">
      </label>
      <span role="status" class="sm:ml-auto"></span>
      <div class="flex items-center gap-2">
        <select class="field w-auto" aria-label="Rows per page">
          <option>10</option><option selected>25</option><option>50</option><option>100</option>
        </select>
        <button type="button" class="btn-secondary">Previous</button>
        <button type="button" class="btn-secondary">Next</button>
      </div>`;
    controls.querySelector("label span").textContent = `Filter loaded rows in ${name}`;
    const search = controls.querySelector("input");
    const status = controls.querySelector("[role=status]");
    const size = controls.querySelector("select");
    const [previous, next] = controls.querySelectorAll("button");
    table.before(controls);

    let page = 0;
    let order = null;
    const columns = Array.from(table.tHead.rows[0].cells);
    const observer = new MutationObserver(() => {
      if (table.tBodies.length === 1) refresh();
    });

    function refresh() {
      const body = table.tBodies[0];
      let rows = Array.from(body.rows).filter(row => row.cells.length === columns.length);
      if (order) {
        const ordered = rows.map(row => ({ row, value: key(row.cells[order.index]) }));
        ordered.sort(({ value: a }, { value: b }) => {
          if (a === null || b === null) return Number(a === null) - Number(b === null);
          return order.direction * (typeof a === "number" && typeof b === "number"
            ? a - b : collator.compare(a, b));
        });
        // Keep existing row nodes, including delegated and direct action handlers.
        if (ordered.some(({ row }, i) => row !== rows[i])) {
          observer.disconnect();
          rows = ordered.map(item => item.row);
          body.append(...rows);
        }
      }
      observer.observe(table, { childList: true, subtree: true, characterData: true, attributeFilter: ["data-sort-value"] });

      const query = search.value.trim().toLowerCase();
      const matches = rows.filter(row => !query || row.textContent.toLowerCase().includes(query));
      const limit = Number(size.value);
      page = Math.max(0, Math.min(page, Math.ceil(matches.length / limit) - 1));
      const start = page * limit;
      const end = Math.min(matches.length, start + limit);
      const visible = new Set(matches.slice(start, end));
      for (const row of rows) row.hidden = !visible.has(row);

      // Use classes because the flex utility overrides the native hidden attribute.
      controls.classList.toggle("hidden", rows.length <= 5 && !query);
      size.parentElement.classList.toggle("hidden", rows.length <= 10);
      status.textContent = matches.length
        ? `${start + 1}–${end} of ${matches.length}${query ? " matches" : " loaded"}`
        : "No matching rows";
      previous.disabled = page === 0;
      next.disabled = end === matches.length;
    }

    columns.forEach((column, index) => {
      const label = column.textContent.trim();
      if (!label || /^actions$/i.test(label) || column.hasAttribute("data-no-sort")) return;
      column.scope = "col";
      const button = document.createElement("button");
      button.type = "button";
      button.className = "inline-flex min-h-7 items-center gap-1 whitespace-nowrap hover:text-orbit-300";
      button.setAttribute("aria-label", `Sort by ${label}`);
      button.innerHTML = `<svg aria-hidden="true" class="h-3 w-3" viewBox="0 0 12 12" stroke="currentColor" fill="none" stroke-width="1.5"><path d="M3 5l3-3 3 3"/><path d="M3 7l3 3 3-3"/></svg>`;
      button.prepend(...column.childNodes);
      column.append(button);
      button.addEventListener("click", () => {
        order = { index, direction: order?.index === index ? -order.direction : 1 };
        for (const heading of columns) {
          heading.removeAttribute("aria-sort");
          const active = heading === column;
          heading.querySelector("button")?.classList.toggle("text-orbit-300", active);
          heading.querySelectorAll("svg path").forEach((path, i) => {
            path.style.opacity = active && i === (order.direction === 1 ? 1 : 0) ? "0" : "1";
          });
        }
        column.setAttribute("aria-sort", order.direction === 1 ? "ascending" : "descending");
        page = 0;
        refresh();
      });
    });
    search.addEventListener("input", () => { page = 0; refresh(); });
    size.addEventListener("change", () => { page = 0; refresh(); });
    previous.addEventListener("click", () => { page--; refresh(); });
    next.addEventListener("click", () => { page++; refresh(); });
    refresh();
  }

  const selector = "table.data-table";
  document.querySelectorAll(selector).forEach(enhance);
  // Some pages replace entire tables when fresh API data arrives.
  new MutationObserver(records => {
    for (const record of records) {
      for (const node of record.removedNodes) {
        if (!node.isConnected) initialized.get(node)?.remove();
      }
      for (const node of record.addedNodes) {
        if (node.nodeType !== Node.ELEMENT_NODE) continue;
        if (node.matches(selector)) enhance(node);
        else node.querySelectorAll(selector).forEach(enhance);
      }
    }
  }).observe(document.body, { childList: true, subtree: true });
})();
