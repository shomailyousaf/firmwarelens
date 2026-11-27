// Shared page furniture
//
// Rule for the whole frontend: text that came from the server is only ever
// placed with textContent (through el() below), never with innerHTML. File
// names, paths and strings found inside firmware are attacker-controlled.

import { api, ApiError } from "./api.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const LEVELS = ["low", "medium", "high", "critical"];

// el("a", { href: "scan.html", class: "link" }, "text", childNode)
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key === "class") node.className = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, "");
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function clear(node) {
  node.replaceChildren();
  return node;
}

export function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function formatDate(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso
    : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function capitalize(text) {
  return text ? text[0].toUpperCase() + text.slice(1) : "";
}

// Severity and level are always written as a word; colour is a second cue, not the only one.
export function severityBadge(severity) {
  return el("span", { class: `sev sev-${severity}` }, capitalize(severity));
}

export function resultCell(scan) {
  if (scan.status === "completed") {
    return el("span", { class: "result" },
      el("span", { class: "result-score" }, String(scan.score)),
      el("span", { class: `sev sev-${scan.level}` }, capitalize(scan.level)));
  }
  return el("span", { class: "sev sev-rejected" }, capitalize(scan.status));
}

// ---- messages -------------------------------------------------------------
export function showMessage(region, kind, text, code) {
  clear(region);
  if (!text) return;
  region.append(el("div", { class: `alert alert-${kind} mb-3`, role: kind === "danger" ? "alert" : "status" },
    text, code ? el("span", { class: "error-code" }, code) : null));
}

export function showError(region, error) {
  if (error instanceof ApiError) showMessage(region, "danger", error.message, error.code);
  else { console.error(error); showMessage(region, "danger", "The page hit an unexpected problem. Reload and try again."); }
}

// ---- confirmation dialog (native <dialog>: focus is trapped, Esc cancels) --
export function confirmAction({ title, body, confirmLabel, danger = false }) {
  return new Promise((resolve) => {
    const cancel = el("button", { type: "button", class: "btn btn-outline-secondary", value: "cancel" }, "Cancel");
    const confirm = el("button", { type: "button", class: `btn ${danger ? "btn-danger" : "btn-primary"}` }, confirmLabel);
    const dialog = el("dialog", { class: "confirm", "aria-labelledby": "confirm-title" },
      el("h2", { id: "confirm-title", class: "h5" }, title),
      el("div", { class: "confirm-body" }, body),
      el("div", { class: "confirm-actions" }, cancel, confirm));
    const finish = (answer) => { dialog.close(); dialog.remove(); resolve(answer); };
    cancel.addEventListener("click", () => finish(false));
    confirm.addEventListener("click", () => finish(true));
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); finish(false); });
    document.body.append(dialog);
    dialog.showModal();
    cancel.focus();                    // the safe choice has focus
  });
}

// ---- tabs -----------------------------------------------------------------
export function setupTabs(tablist) {
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];
  const select = (tab, focus = false) => {
    for (const other of tabs) {
      const on = other === tab;
      other.setAttribute("aria-selected", String(on));
      other.tabIndex = on ? 0 : -1;
      other.classList.toggle("active", on);
      document.getElementById(other.getAttribute("aria-controls")).hidden = !on;
    }
    if (focus) tab.focus();
    history.replaceState(null, "", "#" + tab.getAttribute("aria-controls"));
  };
  tablist.addEventListener("click", (event) => {
    const tab = event.target.closest('[role="tab"]');
    if (tab) select(tab);
  });
  tablist.addEventListener("keydown", (event) => {
    const index = tabs.indexOf(document.activeElement);
    if (index < 0) return;
    if (event.key === "ArrowRight") select(tabs[(index + 1) % tabs.length], true);
    if (event.key === "ArrowLeft") select(tabs[(index - 1 + tabs.length) % tabs.length], true);
  });
  const fromHash = () => tabs.find((tab) => "#" + tab.getAttribute("aria-controls") === location.hash);
  window.addEventListener("hashchange", () => { const tab = fromHash(); if (tab) select(tab); });
  select(fromHash() || tabs[0]);
}

// ---- the pipeline, drawn as a board trace ----------------------------------
const STAGE_WORD = { passed: "Passed", failed: "Stopped here", skipped: "Not run" };

export function pipelineTrace(stages) {
  return el("ol", { class: "trace", "aria-label": "Analysis stages" }, stages.map((stage, index) =>
    el("li", { class: `trace-step is-${stage.status}` },
      el("span", { class: "trace-pad", "aria-hidden": "true" }, String(index + 1)),
      el("span", { class: "trace-text" },
        el("span", { class: "trace-name" }, stage.name),
        el("span", { class: "trace-state" }, STAGE_WORD[stage.status] || stage.status,
          stage.status === "passed" && stage.ms !== undefined ? `, ${stage.ms} ms` : ""),
        stage.detail ? el("span", { class: "trace-detail" }, stage.detail) : null))));
}

// Score on a 0-100 scale with the level boundaries marked, so the reader can
// see how close the image is to the next level and what the admin set.
export function scoreScale(score, thresholds) {
  const bounds = [
    { level: "low", from: 0, to: thresholds.medium },
    { level: "medium", from: thresholds.medium, to: thresholds.high },
    { level: "high", from: thresholds.high, to: thresholds.critical },
    { level: "critical", from: thresholds.critical, to: 100 },
  ];
  const bar = el("div", { class: "scale-bar", "aria-hidden": "true" }, bounds.map((b) => {
    const seg = el("span", { class: `scale-seg sev-bg-${b.level}` + (b.level === score.level ? " is-current" : "") });
    seg.style.flexGrow = String(b.to - b.from);
    return seg;
  }));
  const marker = el("span", { class: "scale-marker" });
  marker.style.left = `${score.value}%`;
  bar.append(marker);
  const labels = el("div", { class: "scale-labels", "aria-hidden": "true" }, bounds.map((b) => {
    const label = el("span", {}, `${capitalize(b.level)} ${b.from}+`);
    label.style.flexGrow = String(b.to - b.from);
    return label;
  }));
  return el("div", { class: "scale" },
    el("p", { class: "visually-hidden" },
      `Score ${score.value} of 100. Medium starts at ${thresholds.medium}, high at ${thresholds.high}, critical at ${thresholds.critical}.`),
    bar, labels);
}

// ---- page start-up -----------------------------------------------------------
function ensureStyles() {
  // Bootstrap comes from the CDN. If the laptop is offline (a demo room with no
  // Wi-Fi), fall back to the copy shipped in /vendor so the pages still look right.
  const probe = el("span", { class: "d-none" });
  document.body.append(probe);
  const loaded = getComputedStyle(probe).display === "none";
  probe.remove();
  if (!loaded) {
    const app = document.querySelector('link[href="css/app.css"]');
    app.before(el("link", { rel: "stylesheet", href: "vendor/bootstrap.min.css" }));
  }
}

function renderNav(user, active) {
  const canSubmit = user.role !== "viewer";
  const links = [
    ["scans", "dashboard.html", "Scans", true],
    ["upload", "upload.html", "Analyse a snapshot", canSubmit],
    ["admin", "admin.html", "Administration", user.role === "admin"],
  ].filter((link) => link[3]);

  const menu = el("div", { class: "nav-menu", id: "nav-menu" },
    el("ul", { class: "nav-links" }, links.map(([key, href, text]) =>
      el("li", {}, el("a", { href, class: key === active ? "is-active" : "", "aria-current": key === active ? "page" : null }, text)))),
    el("div", { class: "nav-user" },
      el("span", { class: "nav-name" }, user.username, el("span", { class: "nav-role" }, user.role)),
      el("button", { type: "button", class: "btn btn-sm btn-nav", onclick: async () => {
        try { await api.logout(); } finally { location.assign("index.html"); }
      } }, "Sign out")));

  const toggle = el("button", { type: "button", class: "nav-toggle", "aria-expanded": "false", "aria-controls": "nav-menu" }, "Menu");
  toggle.addEventListener("click", () => {
    const open = menu.classList.toggle("is-open");
    toggle.setAttribute("aria-expanded", String(open));
  });

  document.getElementById("app-nav").append(
    el("nav", { class: "nav-bar container-xl", "aria-label": "Main" },
      el("a", { class: "brand", href: "dashboard.html" }, "FirmwareLens"), toggle, menu));
}

// Call first on every signed-in page. Returns the user, or null if the page
// is not for their role (the server refuses the data either way).
export async function initPage({ active, roles = null } = {}) {
  ensureStyles();
  const user = await api.me();
  renderNav(user, active);
  document.body.classList.remove("is-loading");
  if (roles && !roles.includes(user.role)) {
    clear(document.querySelector("main")).append(
      el("div", { class: "container-xl page" },
        el("h1", { class: "page-title" }, "Not available"),
        el("p", {}, "Your account does not have permission to view this page."),
        el("a", { class: "btn btn-primary", href: "dashboard.html" }, "Back to scans")));
    return null;
  }
  return user;
}

export { ensureStyles };
