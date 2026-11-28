// The only file that talks to the server
//
// Every page calls the functions exported here; none of them calls fetch()
// directly. If the backend renames a route or a field, this is the one place
// to change. Routes and error codes are listed in backend/README.md.

let csrfToken = null;

export class ApiError extends Error {
  constructor(status, code, message, body) {
    super(message);
    this.status = status;
    this.code = code;
    this.body = body || {};
  }
}

// Only one of this app's own pages is accepted as a return address after sign-in.
export function safeNext(value) {
  return typeof value === "string" && /^(dashboard|upload|scan|compare|admin)\.html(\?[A-Za-z0-9._~\-=&%]*)?$/.test(value)
    ? value : "dashboard.html";
}

async function request(method, path, { json, form, raw = false, redirectOn401 = true } = {}) {
  const headers = { Accept: "application/json" };
  let body;
  if (json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  } else if (form) {
    body = form;                       // the browser sets the multipart boundary
  }
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let response;
  try {
    response = await fetch(path, { method, headers, body, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "FL-NET-000", "The server cannot be reached. Check that it is running, then try again.");
  }
  if (response.ok && raw) return response.blob();

  let data = null;
  try { data = await response.json(); } catch { /* not JSON: handled below */ }

  if (!response.ok) {
    const err = (data && data.error) || {};
    if (response.status === 401 && redirectOn401) {
      const here = location.pathname.split("/").pop() + location.search;
      location.replace("index.html?next=" + encodeURIComponent(here));
      return new Promise(() => {});    // the page is leaving; nothing more should run
    }
    throw new ApiError(response.status, err.code || "FL-GEN-" + response.status,
      err.message || "The request failed.", data);
  }
  return data;
}

function query(params) {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== undefined && value !== null && value !== "") q.set(key, value);
  }
  const text = q.toString();
  return text ? "?" + text : "";
}

export const api = {
  // session
  async login(username, password) {
    const data = await request("POST", "/api/auth/login", { json: { username, password }, redirectOn401: false });
    csrfToken = data.csrf_token;
    return data.user;
  },
  async me({ redirect = true } = {}) {
    const data = await request("GET", "/api/auth/me", { redirectOn401: redirect });
    csrfToken = data.csrf_token;
    return data.user;
  },
  logout: () => request("POST", "/api/auth/logout"),

  // reference data
  meta: () => request("GET", "/api/meta"),
  stats: () => request("GET", "/api/stats"),

  // scans
  listScans: (filters) => request("GET", "/api/scans" + query(filters)),
  getScan: async (id) => (await request("GET", "/api/scans/" + encodeURIComponent(id))).scan,
  submitScan(file, label) {
    const form = new FormData();
    form.append("file", file);
    form.append("label", label || "");
    return request("POST", "/api/scans", { form });
  },
  deleteScan: (id) => request("DELETE", "/api/scans/" + encodeURIComponent(id)),
  async downloadReport(id, format) {
    const blob = await request("GET", `/api/scans/${encodeURIComponent(id)}/report.${format}`, { raw: true });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `firmwarelens-${id.slice(0, 8)}.${format}`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  // administration
  getConfig: () => request("GET", "/api/admin/config"),
  saveConfig: (config) => request("PUT", "/api/admin/config", { json: { config } }),
  listAudit: (filters) => request("GET", "/api/admin/audit" + query(filters)),
  verifyAudit: () => request("GET", "/api/admin/audit/verify"),
  listUsers: async () => (await request("GET", "/api/admin/users")).items,
  createUser: (user) => request("POST", "/api/admin/users", { json: user }),
  updateUser: (id, changes) => request("PATCH", "/api/admin/users/" + encodeURIComponent(id), { json: changes }),
};
