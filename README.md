# FirmwareLens

Embedded firmware static triage (Proposal 35, Class 3, Group 3).

Upload a .zip of an unpacked firmware folder. FirmwareLens reads the files,
runs six static checks without executing anything, and shows a scored,
explained result with an evidence report you can export.

## Team

| Member | Name | Part | Folder |
|---|---|---|---|
| A | Shomail e Zahra | Backend: API, sign-in, database, upload safety, manifest and inventory (FR-1, FR-2) | `backend/` |
| B | Shafaq Hanif | Security engine: entropy and strings, credential and config checks, risk score (FR-3, FR-4, FR-5) | `engine/`, `testdata/` |
| C | Zainab Khalid | Frontend, evidence report and integration (FR-6) | `frontend/`, `tests/test_integration.py` |

## How the parts connect

```
browser pages (frontend/)
      |  fetch, session cookie, CSRF header        frontend/js/api.js
      v
backend (backend/)        sign-in, roles, upload safety, manifest, inventory,
      |                   encrypted storage, audit log, reports
      |  analyse(root, config, inventory, manifest)   backend/engine_bridge.py
      v
engine (engine/)          indicators, checks, risk score
```

The backend serves the pages itself, so there is one address for everything.

## Run it

You need Python 3.10 or newer. From this folder:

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

**Accounts.** The first start creates `admin`, `analyst` and `viewer` with
random passwords, prints them once, and saves them to
`data/initial-passwords.txt`. There are no default passwords. More in
[`backend/README.md`](backend/README.md).

**Test firmware.** `python -m testdata.build_testdata` writes five safe,
synthetic snapshots to `testdata/zips/`. Upload them on the "Analyse a
snapshot" page.

## Check it

```
python -m pytest
```

435 tests, about 10 seconds. They are in three groups:

| Tests | What they cover |
|---|---|
| `tests/test_auth.py`, `test_upload.py`, `test_admin.py` and the other backend tests | The backend on its own, with a stand-in engine |
| `tests/test_engine_*.py` | The engine on its own; accuracy figures are in [`engine/ACCURACY_RESULTS.md`](engine/ACCURACY_RESULTS.md) |
| `tests/test_integration.py` | All three parts together through the real HTTP API: T1 to T6, T-final, reports, audit trail, and that the pages and the backend agree |

## Demo walkthrough (about 12 minutes)

1. **Sign in as analyst.** Try a wrong password first: the message is the same
   for a wrong username and a wrong password.
2. **Analyse `clean_router.zip`.** Score 0, low risk, all six stages passed.
3. **Analyse `secrets_camera.zip`** (T1). Critical. Open a finding: rule, file,
   line, masked evidence, why, what to do. Open the Score breakdown tab.
4. **Analyse `startup_gateway.zip`** (T2) and **`packed_sensor.zip`** (T3). On
   the packed one, open Files and sort by entropy.
5. **Analyse `false_positives.zip`** (T6). Score 0. The Set aside tab lists
   each look-alike and why it was not reported.
6. **Upload a broken file** (T4): rename any text file to `.zip`. It is
   refused with a code, and the record shows stage 1 stopped.
7. **Export the PDF** for the camera scan: masked evidence, archive hash,
   engine and rule-set version, and the settings the score was worked out with.
8. **Scans page:** filter by level, select two scans, Compare.
9. **Sign in as viewer** in a private window. Results are readable; there is
   no upload or export. Type `/api/admin/audit` in the address bar: the server
   answers `FL-AUTH-003`, the same generic message every time.
10. **Sign in as admin.** Administration: set Entropy threshold to 8 and save
    (the confirmation lists the change). As analyst, upload
    `packed_sensor.zip` again: a new result under configuration 2. Compare it
    with the first one: same archive, `entropy_threshold: 7.2 -> 8`.
11. **Audit log:** sign-ins, the denial, the settings change, every decision
    and the export. Click **Check log integrity**.
12. **Restart** the server (Ctrl+C, `python -m backend`) and reload: the
    history is intact and the stored results still open.

## Where each requirement is

| Requirement | In the interface | In the code |
|---|---|---|
| FR-1 Manifest import | Analyse a snapshot; stage 1 | `backend/upload.py`, `backend/inventory.py` |
| FR-2 File and type inventory | Files tab | `backend/inventory.py` |
| FR-3 Entropy and string indicators | Findings (ENT, STR); entropy bars in Files | `engine/indicators.py` |
| FR-4 Credential and config checks | Findings (SEC, CRED, CFG, START, MAN) | `engine/checks.py` |
| FR-5 Risk score | Score, scale, Score breakdown tab | `engine/scoring.py` |
| FR-6 Evidence report | Export PDF / JSON; Record tab | `backend/reports.py`, `frontend/js/scan.js` |
| Dashboard, history, filters, compare | Scans, Compare | `frontend/js/dashboard.js`, `compare.js` |
| Role-based access | Menus differ per role; the server refuses the rest | `backend/deps.py` |
| Audit evidence | Administration, Audit log | `backend/audit.py` |

Rules and thresholds: [`engine/DETECTION_RULES.md`](engine/DETECTION_RULES.md).
Routes, error codes and security controls: [`backend/README.md`](backend/README.md).

## Frontend

Plain HTML, CSS and JavaScript with `fetch()`; Bootstrap 5.3 from the CDN,
pinned with an integrity hash, with a local copy in `frontend/vendor/` if the
CDN cannot be reached. No build step.

| Page | What it does | Who can open it |
|---|---|---|
| `index.html` | Sign in | everyone |
| `dashboard.html` | Scan history, filters, pick two scans to compare | all roles |
| `upload.html` | Submit a .zip of an unpacked firmware folder | admin, analyst |
| `scan.html` | Result: score, six stages, findings, files, record, export | all roles (export: admin, analyst) |
| `compare.html` | Two scans side by side, rule by rule | all roles |
| `admin.html` | Detection settings, users, audit log | admin |

```
frontend/
  *.html            the six pages
  css/app.css       the look: dark glass panels over a background picture
  img/              the background picture (wide and phone versions)
  js/api.js         the only file that talks to the server
  js/ui.js          shared helpers: safe DOM building, navigation, dialogs, tabs
  js/<page>.js      one script per page
  vendor/           local copy of Bootstrap
```

Rules the pages follow, checked by `tests/test_integration.py`:

- **Untrusted text is never inserted as HTML.** File names and strings found
  in firmware are attacker controlled, so every page builds DOM nodes with
  text content through `el()` in `js/ui.js`. The Content-Security-Policy
  header (no inline script) is the backstop.
- **One file talks to the server:** `js/api.js`. It sends the CSRF token,
  turns error bodies into an error with a stable code, and returns to the
  sign-in page when the session has ended.
- **The browser is not a security control.** Hidden buttons and the size check
  before upload are conveniences. The server enforces roles, limits and
  validation.

## Look and background picture

Dark theme with translucent panels over a full-screen picture. Colours:
Periwinkle `#E3D9FC`, Hyper Magenta `#BF40FA`, Ultrasonic Blue `#4928C2`,
Black `#040607`. To change the picture, replace `frontend/img/bg-landscape.jpg`
and `frontend/img/bg-portrait.jpg`; nothing else needs editing.

The current picture was supplied by a team member. **Source and licence: to be
confirmed.** Fill this in, or swap the picture for one you are allowed to use,
before the project is submitted.
