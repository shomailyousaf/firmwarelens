// Submit a snapshot.
//
// The checks here (file type, size) only save the user a wasted upload. The
// server repeats every one of them and is the only thing that decides.
import { api, ApiError } from "./api.js";
import { clear, el, formatBytes, initPage, showError, showMessage } from "./ui.js";

const form = document.getElementById("upload-form");
const input = document.getElementById("file");
const drop = document.getElementById("drop");
const chosen = document.getElementById("chosen");
const limitText = document.getElementById("limit");
const message = document.getElementById("message");
const outcome = document.getElementById("outcome");
const button = document.getElementById("submit");

let maxBytes = Infinity;
let file = null;

function choose(candidate) {
  showMessage(message, "", "");
  outcome.hidden = true;
  file = null;
  chosen.textContent = "";
  if (!candidate) return;
  if (!/\.zip$/i.test(candidate.name)) {
    showMessage(message, "danger", "Choose a .zip file. Zip the unpacked firmware folder first.");
    return;
  }
  if (candidate.size > maxBytes) {
    showMessage(message, "danger",
      `That file is ${formatBytes(candidate.size)}. The limit is ${formatBytes(maxBytes)}. You can still submit it to see the server refuse it.`);
  }
  file = candidate;
  chosen.textContent = `${candidate.name} (${formatBytes(candidate.size)})`;
}

input.addEventListener("change", () => choose(input.files[0]));
for (const type of ["dragenter", "dragover"]) {
  drop.addEventListener(type, (event) => { event.preventDefault(); drop.classList.add("is-over"); });
}
for (const type of ["dragleave", "drop"]) {
  drop.addEventListener(type, (event) => { event.preventDefault(); drop.classList.remove("is-over"); });
}
drop.addEventListener("drop", (event) => choose(event.dataTransfer.files[0]));

function showRefused(error) {
  const scan = error.body.scan;
  clear(outcome).append(el("div", {},
    el("h2", { class: "panel-title" }, "Upload refused"),
    el("p", {}, error.message, el("span", { class: "error-code" }, error.code)),
    scan ? el("p", { class: "muted" }, "Nothing from the archive was kept. The refusal is recorded in the scan history and the audit log.") : null,
    scan ? el("a", { class: "btn btn-outline-primary", href: `scan.html?id=${encodeURIComponent(scan.id)}` }, "Open the record") : null));
  outcome.hidden = false;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!file) {
    showMessage(message, "danger", "Choose a .zip file to analyse.");
    return;
  }
  button.disabled = true;
  button.textContent = "Analysing";
  showMessage(message, "", "");
  outcome.hidden = true;
  try {
    const data = await api.submitScan(file, form.label.value.trim());
    const suffix = data.duplicate ? "&duplicate=1" : "";
    location.assign(`scan.html?id=${encodeURIComponent(data.scan.id)}${suffix}`);
  } catch (error) {
    if (error instanceof ApiError && error.code.startsWith("FL-UPL")) showRefused(error);
    else if (error instanceof ApiError && error.code === "FL-ENG-001") showRefused(error);
    else showError(message, error);
  } finally {
    button.disabled = false;
    button.textContent = "Analyse snapshot";
  }
});

const user = await initPage({ active: "upload", roles: ["admin", "analyst"] });
if (user) {
  try {
    const meta = await api.meta();
    maxBytes = meta.limits.max_upload_mb * 1024 * 1024;
    limitText.textContent = `Up to ${meta.limits.max_upload_mb} MB`;
  } catch (error) {
    limitText.textContent = "";
    showError(message, error);
  }
}
