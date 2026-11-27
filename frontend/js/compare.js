// Two scans side by side.
import { api } from "./api.js";
import { SEVERITIES, el, formatDate, initPage, resultCell, severityBadge, showError, showMessage } from "./ui.js";

const params = new URLSearchParams(location.search);
const message = document.getElementById("message");
const content = document.getElementById("content");

const keyOf = (f) => [f.rule_id, f.path, f.line ?? "", f.evidence].join("|");
const where = (f) => (f.line ? `${f.path} : line ${f.line}` : f.path);

function flatten(object, prefix = "") {
  const flat = {};
  for (const [key, value] of Object.entries(object)) {
    if (value && typeof value === "object" && !Array.isArray(value)) Object.assign(flat, flatten(value, `${prefix}${key}.`));
    else flat[prefix + key] = Array.isArray(value) ? value.join(", ") || "none" : value;
  }
  return flat;
}

function scanPanel(tag, scan) {
  return el("section", { class: "panel", "aria-label": `Scan ${tag}` },
    el("h2", { class: "panel-title" }, el("span", { class: "versus-tag" }, tag),
      el("a", { href: `scan.html?id=${encodeURIComponent(scan.id)}` }, scan.label)),
    el("p", { class: "mb-2" }, resultCell(scan)),
    el("p", { class: "muted mb-0" }, `${scan.finding_count} findings. ${scan.filename}, ${formatDate(scan.created_at)}, configuration v${scan.config_version}.`));
}

function findingTable(caption, findings) {
  if (!findings.length) return el("p", { class: "muted" }, "None.");
  const sorted = [...findings].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  return el("div", { class: "table-wrap" }, el("div", { class: "table-responsive" },
    el("table", { class: "table" },
      el("caption", { class: "visually-hidden" }, caption),
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Severity"), el("th", { scope: "col" }, "Rule"),
        el("th", { scope: "col" }, "Location"), el("th", { scope: "col" }, "Evidence"))),
      el("tbody", {}, sorted.map((f) => el("tr", {},
        el("td", {}, severityBadge(f.severity)),
        el("td", {}, f.rule_name, el("span", { class: "cell-sub mono" }, f.rule_id)),
        el("td", { class: "mono" }, where(f)),
        el("td", { class: "mono" }, f.evidence)))))));
}

function render(a, b) {
  const fa = a.result.findings, fb = b.result.findings;
  const keysA = new Set(fa.map(keyOf)), keysB = new Set(fb.map(keyOf));
  const onlyA = fa.filter((f) => !keysB.has(keyOf(f)));
  const onlyB = fb.filter((f) => !keysA.has(keyOf(f)));
  const both = fa.filter((f) => keysB.has(keyOf(f)));

  const diff = b.score - a.score;
  const sentence = diff === 0 ? "Both scans have the same score."
    : `B scores ${Math.abs(diff)} ${Math.abs(diff) === 1 ? "point" : "points"} ${diff > 0 ? "higher" : "lower"} than A.`;

  const rules = new Map();
  for (const [index, list] of [fa, fb].entries()) {
    for (const f of list) {
      const row = rules.get(f.rule_id) || { id: f.rule_id, name: f.rule_name, severity: f.severity, counts: [0, 0] };
      row.counts[index] += 1;
      rules.set(f.rule_id, row);
    }
  }
  const ruleRows = [...rules.values()].sort((x, y) => SEVERITIES.indexOf(x.severity) - SEVERITIES.indexOf(y.severity) || x.id.localeCompare(y.id));

  const cfgA = flatten(a.result.config), cfgB = flatten(b.result.config);
  const cfgChanges = Object.keys(cfgB).filter((k) => String(cfgA[k]) !== String(cfgB[k]));
  const sameArchive = a.sha256 && a.sha256 === b.sha256;

  // el() drops empty children; the browser's own append() would print "null".
  content.append(el("div", {},
    el("div", { class: "versus mb-4" }, scanPanel("A", a), scanPanel("B", b)),
    el("p", { class: "fs-5 fw-bold mb-1" }, sentence),
    el("p", { class: "muted" }, sameArchive
      ? "Both scans are of the same archive (same SHA-256), so any difference comes from the configuration."
      : "The scans are of different archives."),

    cfgChanges.length ? el("section", { class: "panel mb-4" },
      el("h2", { class: "panel-title" }, `Settings that differ (v${a.config_version} to v${b.config_version})`),
      el("ul", { class: "changes" }, cfgChanges.map((k) => el("li", {}, `${k}: ${cfgA[k]} -> ${cfgB[k]}`)))) : null,

    el("h2", { class: "h5 mt-4" }, "By rule"),
    ruleRows.length ? el("div", { class: "table-wrap" }, el("div", { class: "table-responsive" },
      el("table", { class: "table" },
        el("caption", { class: "visually-hidden" }, "Number of findings per rule in each scan"),
        el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Rule"), el("th", { scope: "col" }, "Severity"),
          el("th", { scope: "col", class: "num" }, "A"), el("th", { scope: "col", class: "num" }, "B"), el("th", { scope: "col", class: "num" }, "Change"))),
        el("tbody", {}, ruleRows.map((r) => {
          const d = r.counts[1] - r.counts[0];
          return el("tr", {},
            el("td", {}, r.name, el("span", { class: "cell-sub mono" }, r.id)),
            el("td", {}, severityBadge(r.severity)),
            el("td", { class: "num" }, String(r.counts[0])), el("td", { class: "num" }, String(r.counts[1])),
            el("td", { class: "num " + (d > 0 ? "delta-up" : d < 0 ? "delta-down" : "") }, d > 0 ? `+${d}` : d === 0 ? "same" : String(d)));
        })))))
      : el("p", { class: "muted" }, "Neither scan has findings."),

    el("h2", { class: "h5 mt-4" }, `Only in B (${onlyB.length})`), findingTable("Findings only in scan B", onlyB),
    el("h2", { class: "h5 mt-4" }, `Only in A (${onlyA.length})`), findingTable("Findings only in scan A", onlyA),
    el("h2", { class: "h5 mt-4" }, `In both (${both.length})`), findingTable("Findings in both scans", both)));
}

const user = await initPage({ active: "scans" });
if (user) {
  const idA = params.get("a"), idB = params.get("b");
  if (!idA || !idB) {
    showMessage(message, "secondary", "Select two completed scans on the Scans page, then choose Compare.");
  } else {
    try {
      // Older scan is A, newer is B, so "change" reads forward in time.
      const pair = await Promise.all([api.getScan(idA), api.getScan(idB)]);
      pair.sort((x, y) => x.created_at.localeCompare(y.created_at));
      const [a, b] = pair;
      if (a.status !== "completed" || b.status !== "completed") {
        showMessage(message, "secondary", "Only completed scans can be compared. A rejected upload has no findings.");
      } else {
        render(a, b);
      }
    } catch (error) {
      showError(message, error);
    }
  }
}
