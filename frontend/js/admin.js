// Settings, users and the audit log.
// The server checks the admin role on every one of these calls; hiding the
// page from other roles is a convenience, not the control.
import { api } from "./api.js";
import { clear, confirmAction, el, formatDate, initPage, setupTabs, severityBadge, showError, showMessage } from "./ui.js";

const message = document.getElementById("message");
const $ = (id) => document.getElementById(id);
let me = null;

// ---- detection settings ------------------------------------------------------
let saved = null;       // last config from the server
let rules = [];

const FIELDS = [
  ["entropy_threshold", (c) => c.entropy_threshold, (c, v) => { c.entropy_threshold = v; }],
  ["entropy_min_bytes", (c) => c.entropy_min_bytes, (c, v) => { c.entropy_min_bytes = v; }],
  ["lt_medium", (c) => c.level_thresholds.medium, (c, v) => { c.level_thresholds.medium = v; }],
  ["lt_high", (c) => c.level_thresholds.high, (c, v) => { c.level_thresholds.high = v; }],
  ["lt_critical", (c) => c.level_thresholds.critical, (c, v) => { c.level_thresholds.critical = v; }],
  ["w_critical", (c) => c.severity_weights.critical, (c, v) => { c.severity_weights.critical = v; }],
  ["w_high", (c) => c.severity_weights.high, (c, v) => { c.severity_weights.high = v; }],
  ["w_medium", (c) => c.severity_weights.medium, (c, v) => { c.severity_weights.medium = v; }],
  ["w_low", (c) => c.severity_weights.low, (c, v) => { c.severity_weights.low = v; }],
  ["w_info", (c) => c.severity_weights.info, (c, v) => { c.severity_weights.info = v; }],
  ["max_hits_per_rule", (c) => c.max_hits_per_rule, (c, v) => { c.max_hits_per_rule = v; }],
  ["max_upload_mb", (c) => c.limits.max_upload_mb, (c, v) => { c.limits.max_upload_mb = v; }],
];

function fillSettings() {
  const cfg = saved.config;
  for (const [id, read] of FIELDS) $(id).value = read(cfg);
  $("config-version").textContent =
    `Configuration version ${saved.version}, last changed ${formatDate(saved.updated_at)} by ${saved.updated_by}. Every scan records the version it used.`;
  clear($("rules")).append(...rules.map((rule) => {
    const box = el("input", { type: "checkbox", class: "form-check-input", id: `rule-${rule.id}`, dataset: { rule: rule.id } });
    box.checked = !cfg.disabled_rules.includes(rule.id);
    return el("tr", {},
      el("td", {}, box),
      el("td", {}, el("label", { for: `rule-${rule.id}`, class: "cell-main" }, rule.name), el("span", { class: "cell-sub mono" }, rule.id)),
      el("td", {}, severityBadge(rule.severity)),
      el("td", {}, rule.description));
  }));
}

function readSettings() {
  const cfg = structuredClone(saved.config);
  for (const [id, , write] of FIELDS) {
    const value = Number($(id).value);
    if ($(id).value.trim() === "" || Number.isNaN(value)) throw new Error(`Enter a number for "${document.querySelector(`label[for="${id}"]`).textContent}".`);
    write(cfg, value);
  }
  cfg.disabled_rules = [...document.querySelectorAll("#rules input[type=checkbox]")]
    .filter((box) => !box.checked).map((box) => box.dataset.rule);
  return cfg;
}

function flatten(object, prefix = "") {
  const flat = {};
  for (const [key, value] of Object.entries(object)) {
    if (value && typeof value === "object" && !Array.isArray(value)) Object.assign(flat, flatten(value, `${prefix}${key}.`));
    else flat[prefix + key] = Array.isArray(value) ? value.join(", ") || "none" : value;
  }
  return flat;
}

async function loadSettings() {
  const [config, meta] = await Promise.all([api.getConfig(), api.meta()]);
  saved = config;
  rules = meta.rules;
  fillSettings();
}

$("settings-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  let cfg;
  try { cfg = readSettings(); } catch (error) { showMessage(message, "danger", error.message); return; }
  const before = flatten(saved.config), after = flatten(cfg);
  const changes = Object.keys(after).filter((k) => String(before[k]) !== String(after[k]));
  if (!changes.length) { showMessage(message, "secondary", "Nothing has changed."); return; }
  const yes = await confirmAction({
    title: "Save these settings?",
    body: el("div", {},
      el("p", {}, "New scans will use them straight away. Existing scans keep the result and the settings they were made with."),
      el("ul", { class: "changes" }, changes.map((k) => el("li", {}, `${k}: ${before[k]} -> ${after[k]}`)))),
    confirmLabel: "Save settings",
  });
  if (!yes) return;
  try {
    saved = await api.saveConfig(cfg);
    fillSettings();
    showMessage(message, "success", `Settings saved as configuration version ${saved.version}. The change is in the audit log.`);
    loadAudit();
  } catch (error) { showError(message, error); }
});
$("settings-reset").addEventListener("click", () => { fillSettings(); showMessage(message, "", ""); });

// ---- users ---------------------------------------------------------------------
async function loadUsers() {
  const users = await api.listUsers();
  clear($("user-rows")).append(...users.map((user) => {
    const self = user.id === me.id;
    const role = el("select", { class: "form-select form-select-sm", "aria-label": `Role for ${user.username}`, disabled: self },
      ["viewer", "analyst", "admin"].map((r) => el("option", { value: r, selected: r === user.role }, r)));
    role.addEventListener("change", async () => {
      const yes = await confirmAction({
        title: `Change ${user.username} to ${role.value}?`,
        body: el("p", { class: "mb-0" }, "The new role applies to their next request."),
        confirmLabel: "Change role",
      });
      if (!yes) { role.value = user.role; return; }
      await change(user, { role: role.value }, `${user.username} is now ${role.value}.`);
    });
    const toggle = el("button", { type: "button", class: `btn btn-sm ${user.active ? "btn-outline-danger" : "btn-outline-primary"}`, disabled: self },
      user.active ? "Disable" : "Enable");
    toggle.addEventListener("click", async () => {
      if (user.active) {
        const yes = await confirmAction({
          title: `Disable ${user.username}?`,
          body: el("p", { class: "mb-0" }, "They are signed out on their next request and cannot sign in until the account is enabled again."),
          confirmLabel: "Disable account", danger: true,
        });
        if (!yes) return;
      }
      await change(user, { active: !user.active }, `${user.username} ${user.active ? "disabled" : "enabled"}.`);
    });
    return el("tr", {},
      el("td", { class: "cell-main" }, user.username, self ? el("span", { class: "cell-sub" }, "You") : null),
      el("td", {}, role),
      el("td", {}, user.active ? "Active" : el("strong", {}, "Disabled")),
      el("td", {}, formatDate(user.created_at)),
      el("td", { class: "num" }, toggle));
  }));
}

async function change(user, changes, done) {
  try {
    await api.updateUser(user.id, changes);
    showMessage(message, "success", done);
  } catch (error) { showError(message, error); }
  await loadUsers();
  loadAudit();
}

$("user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const username = $("new-username").value.trim().toLowerCase();
  const password = $("new-password").value;
  if (!/^[a-z0-9][a-z0-9_.-]{2,31}$/.test(username)) { showMessage(message, "danger", "Usernames need 3 to 32 lowercase letters, digits, dots, dashes or underscores."); return; }
  if (password.length < 10) { showMessage(message, "danger", "Passwords need at least 10 characters."); return; }
  try {
    await api.createUser({ username, password, role: $("new-role").value });
    event.target.reset();
    showMessage(message, "success", `User ${username} added.`);
    await loadUsers();
    loadAudit();
  } catch (error) { showError(message, error); }
});

// ---- audit log ---------------------------------------------------------------------
const AUDIT_PAGE = 25;
const audit = { event: "", outcome: "", actor: "", offset: 0 };

async function loadAudit() {
  try {
    const page = await api.listAudit({ ...audit, limit: AUDIT_PAGE });
    clear($("audit-rows")).append(...page.items.map((row) => el("tr", {},
      el("td", { class: "text-nowrap" }, formatDate(row.ts)),
      el("td", {}, row.actor, row.role !== "-" ? el("span", { class: "cell-sub" }, row.role) : null),
      el("td", { class: "mono text-nowrap" }, row.event),
      el("td", { class: `outcome-${row.outcome}` }, row.outcome),
      el("td", { class: "mono cell-wide" }, row.target),
      el("td", { class: "cell-detail" }, row.detail))));
    if (!page.items.length) {
      $("audit-rows").append(el("tr", {}, el("td", { colspan: "6", class: "empty" }, "No events match these filters.")));
    }
    const last = audit.offset + page.items.length;
    $("audit-count").textContent = page.total ? `Showing ${audit.offset + 1} to ${last} of ${page.total}. The log is append-only.` : "";
    $("audit-prev").disabled = audit.offset === 0;
    $("audit-next").disabled = last >= page.total;
  } catch (error) { showError(message, error); }
}

$("audit-event").addEventListener("change", (e) => { audit.event = e.target.value; audit.offset = 0; loadAudit(); });
$("audit-outcome").addEventListener("change", (e) => { audit.outcome = e.target.value; audit.offset = 0; loadAudit(); });
let timer = null;
$("audit-actor").addEventListener("input", (e) => {
  clearTimeout(timer);
  timer = setTimeout(() => { audit.actor = e.target.value.trim().toLowerCase(); audit.offset = 0; loadAudit(); }, 250);
});
$("audit-filters").addEventListener("submit", (event) => event.preventDefault());
// Every audit entry is signed together with the one before it. This asks the
// server to re-check the whole chain, so an edited or deleted entry shows up.
$("audit-verify").addEventListener("click", async (event) => {
  event.target.disabled = true;
  try {
    const result = await api.verifyAudit();
    if (result.ok) {
      showMessage(message, "success", `Audit log intact: all ${result.rows_checked} entries match their signatures.`);
    } else {
      showMessage(message, "danger",
        `The audit log has been changed: entry ${result.first_bad_id} does not match its signature. The ${result.rows_checked} entries before it are intact.`);
    }
  } catch (error) { showError(message, error); }
  event.target.disabled = false;
});
$("audit-prev").addEventListener("click", () => { audit.offset = Math.max(0, audit.offset - AUDIT_PAGE); loadAudit(); });
$("audit-next").addEventListener("click", () => { audit.offset += AUDIT_PAGE; loadAudit(); });

// ---- start ---------------------------------------------------------------------------
me = await initPage({ active: "admin", roles: ["admin"] });
if (me) {
  setupTabs($("tabs"));
  try {
    await Promise.all([loadSettings(), loadUsers(), loadAudit()]);
  } catch (error) { showError(message, error); }
}
