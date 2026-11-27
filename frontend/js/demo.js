// Preview mode: answers the frontend's requests from sample data, in the
// browser, so the pages can be opened before the backend exists.
//Used only when DEMO_MODE is true in js/config.js.
//
// It mirrors the routes and JSON shapes js/api.js expects from the server, so
// what you see here is what the real backend has to return. State is kept in
// sessionStorage and is gone when the tab closes.
import { DEMO_DATA } from "./demo-data.js";

const KEY = "firmwarelens-preview";
const SUMMARY = ["id", "label", "filename", "sha256", "size_bytes", "uploaded_by", "created_at",
  "status", "score", "level", "finding_count", "config_version"];

function load() {
  try {
    const saved = sessionStorage.getItem(KEY);
    if (saved) return JSON.parse(saved);
  } catch { /* storage unavailable: start fresh each page */ }
  return { ...structuredClone(DEMO_DATA), user: null };
}

function save(state) {
  try { sessionStorage.setItem(KEY, JSON.stringify(state)); } catch { /* preview still works for this page */ }
}

const ok = (data, status = 200) => ({ status, data });
const fail = (status, code, message) => ({ status, data: { error: { code, message } } });
const DENIED = fail(403, "FL-AUTH-003", "You do not have permission to do that.");
const NOT_FOUND = fail(404, "FL-RES-404", "Not found.");
const summary = (scan) => Object.fromEntries(SUMMARY.map((key) => [key, scan[key]]));
const now = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");

function log(state, event, { outcome = "ok", target = "", detail = "" } = {}) {
  const user = state.user || { username: "anonymous", role: "-" };
  state.audit.push({ id: state.audit.length + 1, ts: now(), actor: user.username, role: user.role,
    event, outcome, target, detail, ip: "127.0.0.1" });
}

function flatten(object, prefix = "") {
  const flat = {};
  for (const [key, value] of Object.entries(object)) {
    if (value && typeof value === "object" && !Array.isArray(value)) Object.assign(flat, flatten(value, `${prefix}${key}.`));
    else flat[prefix + key] = Array.isArray(value) ? value.join(", ") || "none" : value;
  }
  return flat;
}

function page(items, query, fallback) {
  const limit = Math.max(1, Number(query.get("limit")) || fallback);
  const offset = Math.max(0, Number(query.get("offset")) || 0);
  return { items: items.slice(offset, offset + limit), total: items.length, limit, offset };
}

function route(state, method, path, query, { json, form }) {
  // ---- session ----
  if (path === "/api/auth/login") {
    const name = String(json.username || "").trim().toLowerCase();
    const account = state.users.find((u) => u.username === name && u.active);
    if (!account || !json.password) {
      log(state, "login.failed", { outcome: "denied" });
      return fail(401, "FL-AUTH-002", "Username or password is incorrect.");
    }
    state.user = { id: account.id, username: account.username, role: account.role };
    log(state, "login.ok");
    return ok({ user: state.user, csrf_token: "preview" });
  }
  if (!state.user) return fail(401, "FL-AUTH-001", "Sign in to continue.");
  const role = state.user.role;
  const deny = (target) => { log(state, "authz.denied", { outcome: "denied", target }); return DENIED; };

  if (path === "/api/auth/me") return ok({ user: state.user, csrf_token: "preview", idle_seconds: 1800 });
  if (path === "/api/auth/logout") { log(state, "logout"); state.user = null; return ok({ ok: true }); }

  // ---- reference data ----
  if (path === "/api/meta") {
    return ok({ engine: state.engine, rules: state.rules, config_version: state.config.version,
      limits: { max_upload_mb: state.config.config.limits.max_upload_mb },
      disabled_rules: state.config.config.disabled_rules });
  }
  if (path === "/api/stats") {
    const done = state.scans.filter((s) => s.status === "completed");
    const count = (level) => done.filter((s) => s.level === level).length;
    return ok({ total: state.scans.length, completed: done.length, rejected: state.scans.length - done.length,
      by_level: { low: count("low"), medium: count("medium"), high: count("high"), critical: count("critical") } });
  }

  // ---- scans ----
  if (path === "/api/scans" && method === "GET") {
    const q = (query.get("q") || "").toLowerCase();
    const items = state.scans
      .filter((s) => (!query.get("level") || s.level === query.get("level"))
        && (!query.get("status") || s.status === query.get("status"))
        && (!q || s.label.toLowerCase().includes(q) || s.filename.toLowerCase().includes(q)))
      .sort((a, b) => b.created_at.localeCompare(a.created_at))
      .map(summary);
    return ok(page(items, query, 20));
  }
  if (path === "/api/scans" && method === "POST") {
    if (role === "viewer") return deny("POST /api/scans");
    const file = form.get("file");
    const known = state.scans.filter((s) => s.filename === file.name)
      .sort((a, b) => b.created_at.localeCompare(a.created_at))[0];
    if (!known) {
      return fail(501, "FL-PRE-001",
        "Preview mode has no analysis engine, so this file was not analysed. Open one of the sample scans on the Scans page instead.");
    }
    if (known.status !== "completed") return { status: 422, data: { error: known.result.error, scan: summary(known) } };
    return ok({ scan: summary(known), duplicate: true });
  }
  const scanPath = path.match(/^\/api\/scans\/([^/]+)(\/report\.(pdf|json))?$/);
  if (scanPath) {
    const scan = state.scans.find((s) => s.id === scanPath[1]);
    if (!scan) return NOT_FOUND;
    if (scanPath[2]) {
      if (role === "viewer") return deny(`GET ${path}`);
      if (scanPath[3] === "pdf") {
        return fail(501, "FL-PRE-002", "The PDF report is built by the server, so it is not available in preview mode. Export JSON works.");
      }
      log(state, "report.exported", { target: scan.id, detail: "json" });
      return ok({ report: { tool: "FirmwareLens", generated_at: now(), generated_by: state.user.username,
        sanitised: true, note: "Evidence is masked. No file contents are included." },
        scan: summary(scan), result: scan.result });
    }
    if (method === "DELETE") {
      if (role !== "admin") return deny(`DELETE ${path}`);
      state.scans = state.scans.filter((s) => s.id !== scan.id);
      log(state, "scan.deleted", { target: scan.id, detail: `${scan.label} (${scan.status})` });
      return ok({ ok: true });
    }
    return ok({ scan });
  }

  // ---- administration ----
  if (path.startsWith("/api/admin/")) {
    if (role !== "admin") return deny(`${method} ${path}`);
    if (path === "/api/admin/config" && method === "GET") return ok(state.config);
    if (path === "/api/admin/config" && method === "PUT") {
      const before = flatten(state.config.config), after = flatten(json.config);
      const changed = Object.keys(after).filter((k) => String(before[k]) !== String(after[k]))
        .map((k) => `${k}: ${before[k]} -> ${after[k]}`);
      if (changed.length) {
        const from = state.config.version;
        state.config = { version: from + 1, config: json.config, updated_at: now(), updated_by: state.user.username };
        log(state, "config.changed", { target: `v${from} -> v${from + 1}`, detail: changed.join("; ") });
      }
      return ok({ ...state.config, changed });
    }
    if (path === "/api/admin/audit") {
      const items = [...state.audit].reverse().filter((row) =>
        (!query.get("event") || row.event.startsWith(query.get("event")))
        && (!query.get("actor") || row.actor === query.get("actor"))
        && (!query.get("outcome") || row.outcome === query.get("outcome")));
      return ok(page(items, query, 50));
    }
    if (path === "/api/admin/users" && method === "GET") return ok({ items: state.users });
    if (path === "/api/admin/users" && method === "POST") {
      if (state.users.some((u) => u.username === json.username)) return fail(409, "FL-USR-001", "That username is already taken.");
      const user = { id: Math.max(...state.users.map((u) => u.id)) + 1, username: json.username, role: json.role,
        active: true, created_at: now() };
      state.users.push(user);
      log(state, "user.created", { target: user.username, detail: `role ${user.role}` });
      return ok({ user }, 201);
    }
    const userPath = path.match(/^\/api\/admin\/users\/(\d+)$/);
    if (userPath && method === "PATCH") {
      const user = state.users.find((u) => u.id === Number(userPath[1]));
      if (!user) return NOT_FOUND;
      if (user.id === state.user.id) return fail(422, "FL-USR-002", "You cannot change your own role or disable your own account.");
      const changes = [];
      if (json.role && json.role !== user.role) { changes.push(`role ${user.role} -> ${json.role}`); user.role = json.role; }
      if (typeof json.active === "boolean" && json.active !== user.active) { changes.push(json.active ? "enabled" : "disabled"); user.active = json.active; }
      if (changes.length) log(state, "user.updated", { target: user.username, detail: changes.join(", ") });
      return ok({ user });
    }
  }
  return NOT_FOUND;
}

// Same contract as a fetch to the server: resolves to { status, data }.
export async function demoRequest(method, url, options = {}) {
  const parsed = new URL(url, location.href);
  const state = load();
  const answer = route(state, method, parsed.pathname.slice(parsed.pathname.indexOf("/api/")), parsed.searchParams, options);
  save(state);
  await new Promise((resolve) => setTimeout(resolve, 120));     // so loading states are visible
  return answer;
}
