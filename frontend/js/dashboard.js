// Scan history with filters and compare.
import { api } from "./api.js";
import { clear, el, formatDate, initPage, resultCell, showError, showMessage } from "./ui.js";

const PAGE = 15;
const state = { q: "", level: "", status: "", offset: 0, total: 0, selected: new Set() };

const rows = document.getElementById("rows");
const empty = document.getElementById("empty");
const message = document.getElementById("message");
const count = document.getElementById("count");
const compare = document.getElementById("compare");
const prev = document.getElementById("prev");
const next = document.getElementById("next");
const summary = document.getElementById("summary");
const inputs = { q: document.getElementById("q"), level: document.getElementById("level"), status: document.getElementById("status") };

let user = null;

function renderSummary(stats) {
  const tiles = [
    ["", "", "All scans", stats.total, ""],
    ["critical", "completed", "Critical", stats.by_level.critical, "is-critical"],
    ["high", "completed", "High", stats.by_level.high, "is-high"],
    ["medium", "completed", "Medium", stats.by_level.medium, ""],
    ["low", "completed", "Low", stats.by_level.low, ""],
    ["", "rejected", "Rejected", stats.rejected, ""],
  ];
  clear(summary).append(...tiles.map(([level, status, label, value, cls]) => {
    const pressed = state.level === level && (level ? true : state.status === status);
    return el("button", { type: "button", class: cls, "aria-pressed": String(pressed), onclick: () => {
      state.level = level;
      state.status = level ? "" : status;
      inputs.level.value = state.level;
      inputs.status.value = state.status;
      state.offset = 0;
      load();
    } }, el("span", { class: "summary-count" }, String(value)), el("span", { class: "summary-label" }, label));
  }));
}

function updateCompare() {
  compare.disabled = state.selected.size !== 2;
  compare.textContent = state.selected.size === 2 ? "Compare 2 selected"
    : `Compare (select ${2 - Math.min(state.selected.size, 2)} more)`;
}

function renderRows(items) {
  clear(rows);
  for (const scan of items) {
    const box = el("input", { type: "checkbox", class: "form-check-input",
      "aria-label": `Select ${scan.label} to compare`, disabled: scan.status !== "completed" });
    box.checked = state.selected.has(scan.id);
    box.addEventListener("change", () => {
      if (box.checked) {
        if (state.selected.size >= 2) { box.checked = false; return; }
        state.selected.add(scan.id);
      } else {
        state.selected.delete(scan.id);
      }
      updateCompare();
    });
    rows.append(el("tr", {},
      el("td", {}, box),
      el("td", {},
        el("a", { class: "cell-main", href: `scan.html?id=${encodeURIComponent(scan.id)}` }, scan.label),
        el("span", { class: "cell-sub mono" }, scan.filename)),
      el("td", {}, resultCell(scan)),
      el("td", { class: "num" }, scan.status === "completed" ? String(scan.finding_count) : "-"),
      el("td", {}, formatDate(scan.created_at), el("span", { class: "cell-sub" }, `by ${scan.uploaded_by}`)),
      el("td", { class: "num" }, `v${scan.config_version}`)));
  }
}

async function load() {
  try {
    const [stats, page] = await Promise.all([
      api.stats(),
      api.listScans({ q: state.q, level: state.level, status: state.status, limit: PAGE, offset: state.offset }),
    ]);
    state.total = page.total;
    renderSummary(stats);
    renderRows(page.items);

    const filtered = state.q || state.level || state.status;
    empty.hidden = page.items.length > 0;
    if (!page.items.length) {
      clear(empty).append(filtered
        ? "No scans match these filters."
        : user.role === "viewer" ? "No scans yet." : "No scans yet. Analyse a snapshot to see its result here.");
    }
    const first = page.total ? state.offset + 1 : 0;
    const last = state.offset + page.items.length;
    count.textContent = page.total ? `Showing ${first} to ${last} of ${page.total}` : "";
    prev.disabled = state.offset === 0;
    next.disabled = last >= page.total;
    showMessage(message, "", "");
  } catch (error) {
    showError(message, error);
  }
}

let timer = null;
inputs.q.addEventListener("input", () => {
  clearTimeout(timer);
  timer = setTimeout(() => { state.q = inputs.q.value.trim(); state.offset = 0; load(); }, 250);
});
inputs.level.addEventListener("change", () => { state.level = inputs.level.value; state.offset = 0; load(); });
inputs.status.addEventListener("change", () => { state.status = inputs.status.value; state.offset = 0; load(); });
document.getElementById("filters").addEventListener("submit", (event) => event.preventDefault());
prev.addEventListener("click", () => { state.offset = Math.max(0, state.offset - PAGE); load(); });
next.addEventListener("click", () => { state.offset += PAGE; load(); });
compare.addEventListener("click", () => {
  const [a, b] = [...state.selected];
  location.assign(`compare.html?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
});

user = await initPage({ active: "scans" });
if (user) {
  document.getElementById("new-scan").hidden = user.role === "viewer";
  if (new URLSearchParams(location.search).get("deleted")) showMessage(message, "success", "Scan deleted.");
  updateCompare();
  await load();
}
