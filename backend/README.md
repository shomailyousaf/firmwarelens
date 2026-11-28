# FirmwareLens backend

The API, sign-in, database, upload safety, manifest import and file inventory
(Member A, FR-1 and FR-2). It also serves the pages in `frontend/`.

## Run it

You need Python 3.10 or newer. From the repository folder (the one with
`backend/` and `frontend/` in it):

Windows (PowerShell):
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m backend
```

Mac:
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m backend
```

Open <http://127.0.0.1:8000>.

**Accounts.** The first time it starts, the server creates `admin`, `analyst`
and `viewer` with random passwords. It prints them once and saves them to
`data/initial-passwords.txt`. There are no default passwords. To choose your
own on first run, set `FL_ADMIN_PASSWORD`, `FL_ANALYST_PASSWORD` and
`FL_VIEWER_PASSWORD` before starting it. To start again from an empty
database, stop the server and delete the `data/` folder.

**Connecting the pages.** The pages in `frontend/` call this backend through
`frontend/js/api.js` (Member C, integration). `tests/test_integration.py`
checks that every route the pages call exists here.

**Keys file.** The first start also creates two random 256-bit keys in
`keys.json` in your user folder (`C:\Users\<you>\.firmwarelens\` on Windows,
`~/.firmwarelens/` on Mac), not in the project. They are the audit log HMAC key
and the AES key for stored results. Without this file the stored results can't
be read, so keep a copy somewhere safe. If you delete the `data` folder, the
same keys are reused.

**Checking the audit log.** `python -m backend verify-audit` checks every row
of the audit log against its HMAC. Admins can also call `GET /api/admin/audit/verify`.

**Tests.** `python -m pytest` runs the automated tests (109, about 6 seconds).

**Zipping a snapshot.** Zip the unpacked firmware folder (on a Mac: right-click,
Compress). If everything is inside one folder, the server removes that folder
name from the paths. Symbolic links, device files and the `__MACOSX` /
`.DS_Store` extras that macOS adds are not unpacked; they show under
"Archive entries skipped" on the scan's Record tab.

**API explorer.** <http://127.0.0.1:8000/api/docs> lists every route.

## Files

| File | What it does |
|---|---|
| `main.py` | Starts the app: security headers, size checks, routes, serving the pages |
| `routes_auth.py` | Sign in, sign out, who am I |
| `routes_scans.py` | Upload, list, open, delete, export; `/api/meta` and `/api/stats` |
| `routes_admin.py` | Settings, users, audit log (admin only) |
| `upload.py` | FR-1 upload safety: size, zip checks, safe unpacking |
| `inventory.py` | FR-1 manifest import and FR-2 file and type inventory |
| `engine_bridge.py` | Calls the engine and checks what it returns |
| `standin_engine.py` | Used only by the backend's own tests (`FL_ENGINE=standin`) or if `engine/` is missing. Runs no rules, so the score is 0 |
| `reports.py` | JSON and PDF evidence reports |
| `security.py` | Password hashing, sessions, rate limits |
| `deps.py` | Signed-in user, role and CSRF checks for each route |
| `audit.py` | Append-only audit log with a hash chain |
| `config_schema.py` | Checks settings changes from the admin page |
| `db.py` | SQLite tables |
| `settings.py` | Fixed server settings and the upload ceilings |
| `ENGINE_CONTRACT.md` | What the engine (Member B) must provide and return |

## Routes

All routes are under `/api`. Every response is JSON. Errors look like
`{"error": {"code": "FL-...", "message": "..."}}`.

| Route | Who |
|---|---|
| `POST /auth/login`, `GET /auth/me`, `POST /auth/logout` | anyone / signed in |
| `GET /meta`, `GET /stats`, `GET /scans`, `GET /scans/{id}` | any role |
| `POST /scans` (form: `file`, `label`) | admin, analyst |
| `GET /scans/{id}/report.json`, `GET /scans/{id}/report.pdf` | admin, analyst |
| `DELETE /scans/{id}` | admin |
| `GET`/`PUT /admin/config`, `GET /admin/audit`, `GET`/`POST /admin/users`, `PATCH /admin/users/{id}` | admin |

## Error codes

| Code | Meaning |
|---|---|
| `FL-AUTH-001` | Not signed in, or the session ended (401) |
| `FL-AUTH-002` | Wrong username or password (401) |
| `FL-AUTH-003` | Role not allowed (403, logged) |
| `FL-AUTH-004` | Missing or wrong CSRF token (403, logged) |
| `FL-RATE-001` / `002` | Too many failed sign-ins / uploads (429, logged) |
| `FL-UPL-001` | Upload over the size limit (413) |
| `FL-UPL-002` | Not a readable zip, damaged, or no files to analyse |
| `FL-UPL-003` | Unsafe structure: path outside the snapshot, duplicate path, file and folder with the same name |
| `FL-UPL-004` | Too many entries |
| `FL-UPL-005` | Unpacks too large, or compressed suspiciously well (zip bomb) |
| `FL-UPL-006` | Password-protected zip |
| `FL-UPL-007` | No file, or not a `.zip` (400) |
| `FL-ENG-001` | Engine error, timeout or malformed result: scan stored as `failed` (500) |
| `FL-CFG-001` | Invalid settings change (422) |
| `FL-USR-001` to `005` | User management: taken, own account, bad username, bad password, bad role |
| `FL-REQ-001` | Request body in the wrong format (422) |
| `FL-RES-404` | Not found |
| `FL-INT-001` | A stored result failed its integrity check (changed or moved in the database) (500, logged) |
| `FL-GEN-500` | Unexpected server error. Details go to the server log only. |

## Security controls (for the threat model)

| Threat | Control in the code |
|---|---|
| Password guessing | bcrypt hashes; 5 failures per account and 20 per address in 15 minutes, then 429 (`security.py`, `routes_auth.py`) |
| Stolen database: cracking passwords | bcrypt adds a random salt to every password, so the same password gives different hashes and rainbow tables don't work; 2^12 rounds make each guess slow (`security.py`) |
| Stolen database: reading results | Every stored scan result is encrypted with AES-256-GCM; the key is outside the database (`crypto.py`, `routes_scans.py`) |
| Changing stored results | AES-GCM also authenticates: a changed result, or one moved to another scan, fails to decrypt and is reported as `FL-INT-001` and logged |
| Finding valid usernames | Same message and similar timing for a wrong username and a wrong password |
| Default credentials | None: random passwords are generated on first run |
| Session theft | Random 256-bit token in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is stored; 30 min idle and 8 h maximum; new session on every sign-in |
| Cross-site request forgery | CSRF token required in a header on every request that changes something (`deps.py`) |
| Privilege escalation | Role checked by the server on every route and read fresh from the database on each request; admins can't change their own role (`deps.py`, `routes_admin.py`) |
| Path traversal / zip slip | Absolute paths, `..`, drive letters and backslashes reject the whole archive; symbolic links and device files are never created on disk; the final path is checked again before writing (`upload.py`) |
| Zip bombs, denial of service | Size limit while reading, entry count, declared and actual unpacked size, compression ratio, per-file limit, upload rate limit, engine timeout |
| Running uploaded code | Files are only read, never executed; the unpacked folder is deleted after every scan |
| SQL injection | Every query uses `?` placeholders; `LIKE` wildcards are escaped |
| XSS / clickjacking | Content-Security-Policy (`script-src 'self'`), `X-Frame-Options: DENY`, `nosniff`; the pages insert server text as text only |
| Log tampering | Database triggers block UPDATE and DELETE on the audit table; each row carries an HMAC-SHA256 of itself and the row before (a keyed chain), so someone with only the database file can't rebuild it after an edit (`audit.py`) |
| Log injection | Control characters are replaced before writing to the log |
| Information leaks | Generic messages for unexpected errors; no stack traces; no secrets in the log; reports contain masked evidence only |
| Admin sets unsafe limits | Settings are validated, and upload limits can't exceed the ceilings in `settings.py` |

**Known limits.** Rate-limit counters are kept in memory, so they reset when
the server restarts. A slow engine is reported after 120 seconds, but its
thread can't be forcibly stopped. Cookies are not marked `Secure` because the
demo runs on plain `http://127.0.0.1`; set `FL_COOKIE_SECURE=1` behind HTTPS.
The keys file is protected only by your user account's file permissions; a
real deployment would keep the keys in a key vault or hardware module. Scan
labels, file names and the audit log are not encrypted so they can be searched
and filtered.
