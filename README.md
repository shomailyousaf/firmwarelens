# FirmwareLens

Embedded firmware static triage (Proposal 35, Class 3, Group 3).

## Team

| Member | Name | Part | Status |
|---|---|---|---|
| A | Shomail e Zahra | Backend: API, sign-in, database, upload safety | In progress |
| B | Shafaq Hanif | Security engine: rules, entropy, risk score | In progress |
| C | Zainab Khalid | Frontend, reporting and integration | Frontend in this repository |

This repository currently holds the **frontend** by Zainab Khalid. The backend
by Shomail e Zahra and the security engine by Shafaq Hanif will be added next
to it, and then Zainab will connect the three parts.

## See the frontend

The pages run in **preview mode**: they show built-in sample data and need no
backend. You only need Python. From this folder (the one with `serve.py` in it):

```
python serve.py
```

Open <http://localhost:5500> and sign in as `admin`, `analyst` or `viewer`
with any password. Each role sees a different set of pages and buttons.

Opening `index.html` by double-clicking will not work, because browsers block
JavaScript modules on `file://` pages. Use the command above, or the "Live
Server" extension in VS Code. `serve.py` also stops the browser caching old
files, so a normal refresh always shows your latest changes.

The pages show no "preview" notice, so remember it is sample data: in preview
mode nothing is sent anywhere, the sign-in is not real, and changes
(settings, users, deleted scans) last until the tab is closed. Uploading one of
the sample file names (for example `secrets_camera.zip`) opens its stored
result; any other file is refused, because there is no engine yet. PDF export
needs the server; JSON export works.

## Pages

| Page | What it does | Who can open it |
|---|---|---|
| `index.html` | Sign in | everyone |
| `dashboard.html` | Scan history, filters, pick two scans to compare | all roles |
| `upload.html` | Submit a .zip of an unpacked firmware folder | admin, analyst |
| `scan.html` | Result: score, six stages, findings, files, record, export | all roles (export: admin, analyst) |
| `compare.html` | Two scans side by side, rule by rule | all roles |
| `admin.html` | Detection settings, users, audit log | admin |

## Files

```
frontend/
  *.html            the six pages
  css/app.css       the look: dark glass panels over a background picture
  img/              the background picture (wide and phone versions)
  js/config.js      DEMO_MODE switch (true = preview, false = real backend)
  js/api.js         the only file that talks to the server
  js/ui.js          shared helpers: safe DOM building, navigation, dialogs, tabs
  js/<page>.js      one script per page
  js/demo.js        answers requests in the browser while in preview mode
  js/demo-data.js   synthetic sample data (no real firmware or credentials)
  vendor/           local copy of Bootstrap, used only if the CDN is unreachable
```

## Look and background picture

Dark theme with translucent panels over a full-screen picture. Colours:
Periwinkle `#E3D9FC`, Hyper Magenta `#BF40FA`, Ultrasonic Blue `#4928C2`,
Black `#040607`. To change the picture, replace `frontend/img/bg-landscape.jpg`
and `frontend/img/bg-portrait.jpg`; nothing else needs editing.

The current picture was supplied by a team member. **Source and licence: to be
confirmed.** Fill this in, or swap the picture for one you are allowed to use,
before the project is submitted.

## Notes for the team

- **Stack:** plain HTML, CSS and JavaScript with `fetch()`; Bootstrap 5.3 from
  the CDN, pinned with an integrity hash. No build step.
- **Backend (Shomail):** every request the pages make is in `js/api.js`, and
  `js/demo.js` shows the exact JSON each route is expected to return. Build the
  API to match and integration is a one-line change (`DEMO_MODE = false`).
- **Untrusted text:** file names and strings found in firmware are attacker
  controlled. The pages never insert server text as HTML; everything goes
  through `el()` in `js/ui.js`, which uses text nodes. Keep it that way.
- **Engine (Shafaq):** `js/demo-data.js` shows the result the pages display
  for each scan: stages, file inventory, findings with masked evidence, and
  the score breakdown. The engine's output needs the same fields.
- **The browser is not a security control.** Hidden buttons and the size check
  before upload are conveniences. The server must enforce roles, limits and
  validation itself.
