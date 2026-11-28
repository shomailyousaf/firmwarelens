// One scan: decision, stages, findings, score, files, record
import { api } from "./api.js";
import {
  SEVERITIES, capitalize, clear, confirmAction, el, formatBytes, formatDate, initPage,
  pipelineTrace, scoreScale, setupTabs, severityBadge, showError, showMessage,
} from "./ui.js";

const params = new URLSearchParams(location.search);
const id = params.get("id") || "";
const message = document.getElementById("message");
const FILE_PAGE = 200;

const where = (item) => (item.line ? `${item.path} : line ${item.line}` : item.path);

function renderHeader(scan, user) {
  document.title = `${scan.label} - FirmwareLens`;
  document.getElementById("title").textContent = scan.label;
  document.getElementById("subtitle").textContent =
    `${scan.filename}, submitted ${formatDate(scan.created_at)} by ${scan.uploaded_by}`;

  const actions = clear(document.getElementById("actions"));
  if (user.role !== "viewer") {
    for (const [format, text] of [["pdf", "Export PDF report"], ["json", "Export JSON"]]) {
      const button = el("button", { type: "button", class: format === "pdf" ? "btn btn-primary" : "btn btn-outline-primary" }, text);
      button.addEventListener("click", async () => {
        button.disabled = true;
        try {
          await api.downloadReport(scan.id, format);
          showMessage(message, "success", `${format.toUpperCase()} report exported. The export is recorded in the audit log.`);
        } catch (error) { showError(message, error); }
        button.disabled = false;
      });
      actions.append(button);
    }
  }
  if (user.role === "admin") {
    actions.append(el("button", { type: "button", class: "btn btn-outline-danger", onclick: async () => {
      const yes = await confirmAction({
        title: "Delete this scan?",
        body: el("p", { class: "mb-0" }, `"${scan.label}" and its findings are removed for everyone. This cannot be undone. The audit log keeps a record of the deletion.`),
        confirmLabel: "Delete scan", danger: true,
      });
      if (!yes) return;
      try { await api.deleteScan(scan.id); location.assign("dashboard.html?deleted=1"); }
      catch (error) { showError(message, error); }
    } }, "Delete scan"));
  }
}

function renderVerdict(scan) {
  const box = clear(document.getElementById("verdict"));
  const result = scan.result;
  if (scan.status !== "completed") {
    const error = result.error || {};
    box.append(
      el("h2", { class: "verdict-level" }, scan.status === "rejected" ? "Upload rejected" : "Analysis stopped safely"),
      el("p", { class: "mb-1" }, error.message || "", el("span", { class: "error-code" }, error.code || "")),
      el("p", { class: "muted mb-0" }, "No score was produced and nothing from the archive was kept."));
    return;
  }
  const score = result.score;
  box.append(
    el("div", { class: `verdict is-${score.level}` },
      el("div", { class: "verdict-score" }, String(score.value), el("small", {}, "of 100")),
      el("div", {},
        el("h2", { class: "verdict-level" }, `${capitalize(score.level)} risk`),
        el("p", { class: "verdict-action" }, score.recommended_action))),
    scoreScale(score, result.config.level_thresholds));
}

function renderFindings(result) {
  const panel = clear(document.getElementById("findings"));
  const findings = [...result.findings].sort((a, b) =>
    SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.id.localeCompare(b.id));
  document.getElementById("n-findings").textContent = `(${findings.length})`;
  if (!findings.length) {
    panel.append(el("div", { class: "panel empty" }, "No findings. Every enabled rule ran and none matched."));
    return;
  }

  const filter = { severity: "", category: "", text: "" };
  const list = el("div", {});
  const shown = el("p", { class: "muted", "aria-live": "polite" });

  const draw = () => {
    const needle = filter.text.toLowerCase();
    const visible = findings.filter((f) =>
      (!filter.severity || f.severity === filter.severity) &&
      (!filter.category || f.category === filter.category) &&
      (!needle || `${f.path} ${f.rule_id} ${f.rule_name} ${f.evidence}`.toLowerCase().includes(needle)));
    shown.textContent = visible.length === findings.length ? "" : `Showing ${visible.length} of ${findings.length} findings`;
    clear(list);
    if (!visible.length) list.append(el("div", { class: "panel empty" }, "No findings match these filters."));
    for (const f of visible) {
      list.append(el("article", { class: `finding is-${f.severity}` },
        el("div", { class: "finding-head" },
          severityBadge(f.severity),
          el("h3", { class: "finding-title" }, f.rule_name),
          el("span", { class: "finding-id" }, `${f.rule_id}  ${f.id}`)),
        el("p", { class: "finding-where mono" }, where(f)),
        el("pre", { class: "evidence" }, f.evidence),
        el("dl", {},
          el("dt", {}, "Why it was flagged"), el("dd", {}, f.reason),
          el("dt", {}, "What to do"), el("dd", {}, f.recommendation),
          el("dt", {}, "Confidence"), el("dd", {}, capitalize(f.confidence)))));
    }
  };

  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const chips = el("div", { class: "chips", role: "group", "aria-label": "Filter by severity" });
  const chipFor = (value, text) => el("button", { type: "button", class: "chip", "aria-pressed": String(filter.severity === value), onclick: () => {
    filter.severity = value;
    for (const chip of chips.children) chip.setAttribute("aria-pressed", String(chip.dataset.value === value));
    draw();
  }, dataset: { value } }, text);
  chips.append(chipFor("", `All ${findings.length}`),
    ...SEVERITIES.filter((s) => counts[s]).map((s) => chipFor(s, `${capitalize(s)} ${counts[s]}`)));

  const categories = [...new Set(findings.map((f) => f.category))].sort();
  const category = el("select", { class: "form-select", "aria-label": "Filter by category", onchange: (e) => { filter.category = e.target.value; draw(); } },
    el("option", { value: "" }, "Any category"), categories.map((c) => el("option", { value: c }, capitalize(c))));
  const search = el("input", { class: "form-control", type: "search", placeholder: "Search path, rule or evidence",
    "aria-label": "Search findings", oninput: (e) => { filter.text = e.target.value.trim(); draw(); } });

  panel.append(el("div", { class: "toolbar" }, chips, el("div", { class: "chips" }, category, search)), shown, list);
  draw();
}

function renderScore(result) {
  const panel = clear(document.getElementById("score"));
  const score = result.score;
  const cfg = result.config;
  const body = score.breakdown.map((row) => el("tr", {},
    el("td", {}, el("span", { class: "mono" }, row.rule_id), " ", row.rule_name),
    el("td", {}, severityBadge(row.severity)),
    el("td", { class: "num" }, String(row.hits)),
    el("td", { class: "num" }, String(row.counted)),
    el("td", { class: "num" }, String(cfg.severity_weights[row.severity])),
    el("td", { class: "num" }, el("strong", {}, String(row.points)))));
  const raw = score.raw_points ?? score.value;
  panel.append(
    el("p", {}, score.method || ""),
    score.breakdown.length
      ? el("div", { class: "table-wrap" }, el("div", { class: "table-responsive" },
        el("table", { class: "table" },
          el("caption", { class: "visually-hidden" }, "Points contributed by each rule"),
          el("thead", {}, el("tr", {},
            el("th", { scope: "col" }, "Rule"), el("th", { scope: "col" }, "Severity"),
            el("th", { scope: "col", class: "num" }, "Findings"), el("th", { scope: "col", class: "num" }, "Counted"),
            el("th", { scope: "col", class: "num" }, "Points each"), el("th", { scope: "col", class: "num" }, "Points"))),
          el("tbody", {}, body),
          el("tfoot", {}, el("tr", {},
            el("th", { scope: "row", colspan: "5" }, raw > 100 ? `Total (${raw} points, capped at 100)` : "Total"),
            el("td", { class: "num" }, el("strong", {}, String(score.value))))))))
      : el("div", { class: "panel empty" }, "No rule matched, so the score is 0."),
    el("p", { class: "muted mt-3 mb-0" },
      `Levels in configuration v${result.config_version}: medium from ${cfg.level_thresholds.medium}, high from ${cfg.level_thresholds.high}, critical from ${cfg.level_thresholds.critical}.`,
      cfg.disabled_rules.length ? ` Rules switched off: ${cfg.disabled_rules.join(", ")}.` : ""));
}

function renderFiles(result) {
  const panel = clear(document.getElementById("files"));
  const cfg = result.config;
  const items = result.inventory;
  document.getElementById("n-files").textContent = `(${items.length})`;
  const view = { text: "", type: "", key: "path", dir: 1, limit: FILE_PAGE };
  const tbody = el("tbody", {});
  const foot = el("div", { class: "table-foot" });
  const headers = {};

  const draw = () => {
    const needle = view.text.toLowerCase();
    const visible = items
      .filter((i) => (!view.type || i.type === view.type) && (!needle || i.path.toLowerCase().includes(needle)))
      .sort((a, b) => (typeof a[view.key] === "number" ? a[view.key] - b[view.key] : String(a[view.key]).localeCompare(String(b[view.key]))) * view.dir);
    clear(tbody);
    for (const item of visible.slice(0, view.limit)) {
      const over = item.entropy >= cfg.entropy_threshold && item.size >= cfg.entropy_min_bytes;
      const fill = el("span", {});
      fill.style.width = `${(item.entropy / 8) * 100}%`;
      tbody.append(el("tr", {},
        el("td", { class: "mono" }, item.path),
        el("td", {}, item.type, el("span", { class: "cell-sub" }, item.category)),
        el("td", { class: "num" }, formatBytes(item.size)),
        el("td", {}, el("span", { class: "entropy" + (over ? " is-over" : "") },
          el("span", { class: "entropy-bar", "aria-hidden": "true" }, fill),
          el("span", { class: "entropy-value" }, item.entropy.toFixed(2)),
          over ? el("span", { class: "visually-hidden" }, "at or above the threshold") : null)),
        el("td", { class: "mono", title: item.sha256 }, item.sha256.slice(0, 16))));
    }
    clear(foot).append(el("p", {}, `Showing ${Math.min(view.limit, visible.length)} of ${visible.length} files`));
    if (visible.length > view.limit) {
      foot.append(el("button", { type: "button", class: "btn btn-outline-secondary", onclick: () => { view.limit = Infinity; draw(); } }, "Show all"));
    }
    for (const [key, th] of Object.entries(headers)) {
      th.setAttribute("aria-sort", key === view.key ? (view.dir === 1 ? "ascending" : "descending") : "none");
    }
  };

  const sortable = (key, text, cls) => {
    headers[key] = el("th", { scope: "col", class: cls || "", "aria-sort": "none" },
      el("button", { type: "button", onclick: () => {
        view.dir = view.key === key ? -view.dir : (key === "path" || key === "type" ? 1 : -1);
        view.key = key;
        draw();
      } }, text));
    return headers[key];
  };

  const types = [...new Set(items.map((i) => i.type))].sort();
  panel.append(
    el("div", { class: "toolbar" },
      el("p", { class: "muted mb-0" }, `Entropy is flagged at ${cfg.entropy_threshold} bits per byte or more, on files of at least ${cfg.entropy_min_bytes} bytes.`),
      el("div", { class: "chips" },
        el("select", { class: "form-select", "aria-label": "Filter by file type", onchange: (e) => { view.type = e.target.value; draw(); } },
          el("option", { value: "" }, "Any type"), types.map((t) => el("option", { value: t }, t))),
        el("input", { class: "form-control", type: "search", placeholder: "Search paths", "aria-label": "Search file paths",
          oninput: (e) => { view.text = e.target.value.trim(); draw(); } }))),
    el("div", { class: "table-wrap" }, el("div", { class: "table-responsive" },
      el("table", { class: "table" },
        el("caption", { class: "visually-hidden" }, "Files in the snapshot. Column headers sort the table."),
        el("thead", {}, el("tr", {}, sortable("path", "Path"), sortable("type", "Type"), sortable("size", "Size", "num"),
          sortable("entropy", "Entropy"), el("th", { scope: "col" }, "SHA-256 (first 16)"))),
        tbody))),
    foot);
  draw();
}

function renderAside(result) {
  const panel = clear(document.getElementById("aside"));
  const items = result.suppressed || [];
  document.getElementById("n-aside").textContent = `(${items.length})`;
  panel.append(el("p", {}, "These looked like a match but were not reported, for the reason shown. They do not affect the score. Check them if you think a rule is too lenient."));
  if (!items.length) {
    panel.append(el("div", { class: "panel empty" }, "Nothing was set aside."));
    return;
  }
  panel.append(el("div", { class: "table-wrap" }, el("div", { class: "table-responsive" },
    el("table", { class: "table" },
      el("caption", { class: "visually-hidden" }, "Matches set aside as false positives"),
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Rule"), el("th", { scope: "col" }, "Location"), el("th", { scope: "col" }, "Why it was set aside"))),
      el("tbody", {}, items.map((s) => el("tr", {},
        el("td", {}, el("span", { class: "mono" }, s.rule_id), el("span", { class: "cell-sub" }, s.rule_name || "")),
        el("td", { class: "mono" }, where(s)),
        el("td", {}, s.reason))))))));
}

function renderRecord(scan) {
  const panel = clear(document.getElementById("record"));
  const result = scan.result;
  const manifest = result.manifest || {};
  const cfg = result.config;
  const device = [manifest.vendor, manifest.name, manifest.version].filter(Boolean).join(" ");
  const rows = [
    ["Scan ID", el("span", { class: "mono" }, scan.id)],
    ["Archive", el("span", { class: "mono" }, scan.filename)],
    ["Archive SHA-256", el("span", { class: "mono" }, scan.sha256 || "not recorded")],
    ["Archive size", formatBytes(scan.size_bytes)],
    ["Submitted", `${formatDate(scan.created_at)} by ${scan.uploaded_by}`],
    ["Engine", `${result.engine.name} ${result.engine.version}, rule set ${result.engine.ruleset}`],
    ["Configuration", `Version ${scan.config_version}`],
    ["Analysis time", `${result.timing_ms} ms`],
    ["Snapshot", `${manifest.file_count} files, ${formatBytes(manifest.total_bytes || 0)}${device ? `, declared as ${device}` : ""}`],
    ["Manifest", manifest.declared ? `manifest.json supplied, ${manifest.declared_files} files declared and checked` : "None supplied. The inventory was built from the archive."],
    ["Entropy threshold", `${cfg.entropy_threshold} bits per byte, files of ${cfg.entropy_min_bytes} bytes or more`],
    ["Points per finding", Object.entries(cfg.severity_weights).map(([k, v]) => `${k} ${v}`).join(", ")],
    ["Level boundaries", `medium ${cfg.level_thresholds.medium}, high ${cfg.level_thresholds.high}, critical ${cfg.level_thresholds.critical}`],
    ["Rules switched off", cfg.disabled_rules.length ? cfg.disabled_rules.join(", ") : "None"],
  ];
  panel.append(
    el("p", {}, "Everything needed to reproduce this decision: the same archive, engine version and configuration give the same result."),
    el("div", { class: "panel" }, el("dl", { class: "record" }, rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]))));
  if ((manifest.skipped || []).length) {
    panel.append(el("div", { class: "panel" },
      el("h3", { class: "panel-title" }, `Archive entries skipped (${manifest.skipped.length})`),
      el("ul", { class: "mb-0" }, manifest.skipped.slice(0, 100).map((s) => el("li", {}, el("span", { class: "mono" }, s.path), `: ${s.reason}`)))));
  }
}

const user = await initPage({ active: "scans" });
if (user) {
  try {
    const scan = await api.getScan(id);
    renderHeader(scan, user);
    if (params.get("duplicate")) {
      showMessage(message, "info", "This archive was already analysed with the current configuration, so the stored result is shown. Change a setting to analyse it again.");
    }
    renderVerdict(scan);
    clear(document.getElementById("stages")).append(pipelineTrace(scan.result.stages));
    if (scan.status === "completed") {
      renderFindings(scan.result);
      renderScore(scan.result);
      renderFiles(scan.result);
      renderAside(scan.result);
      renderRecord(scan);
      document.getElementById("details").hidden = false;
      setupTabs(document.getElementById("tabs"));
    }
  } catch (error) {
    document.getElementById("title").textContent = error.status === 404 ? "Scan not found" : "This scan could not be shown";
    document.getElementById("verdict").hidden = true;
    document.getElementById("stages").closest("section").hidden = true;
    showError(message, error);
  }
}
