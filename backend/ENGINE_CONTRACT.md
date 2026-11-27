# Engine contract (Member B)

The backend does the upload safety, reads `manifest.json` and builds the file
list with type, size, SHA-256 and entropy for every file (FR-1 and FR-2). The
engine only has to do the detection and the score (FR-3, FR-4 and the risk score).

Put the engine in a folder called `engine/` at the top of the repo, next to
`backend/` and `frontend/`. Its `engine/__init__.py` needs these three things:

```python
from pathlib import Path

ENGINE = {"name": "firmwarelens-engine", "version": "1.0.0", "ruleset": "2026.11.1"}

RULES = [
    {"id": "SEC-001", "name": "Private key in image", "category": "secrets",
     "severity": "critical", "confidence": "high",
     "description": "A PEM private key block is stored in the firmware."},
    # the other rules, same as frontend/js/demo-data.js
]

def analyse(root: Path, config: dict, inventory: list, manifest: dict) -> dict:
    ...
```

The backend finds it by itself when it starts. Until then it uses
`backend/standin_engine.py`, which runs no rules.

## What the engine gets

| Argument | What it is |
|---|---|
| `root` | folder with the unpacked snapshot. Read files only, never run anything from it. It is deleted after `analyse` returns. |
| `config` | settings from the admin page, for example `entropy_threshold`, `entropy_min_bytes`, `severity_weights`, `level_thresholds`, `max_hits_per_rule`, `disabled_rules` |
| `inventory` | one entry per file: `path`, `size`, `sha256`, `type`, `category`, `entropy` |
| `manifest` | `declared`, `name`, `vendor`, `version`, `declared_files`, `file_count`, `total_bytes`, `skipped`, and `declared_hashes` (path to sha256 from manifest.json, for the MAN rules) |

## What the engine returns

| Key | What it is |
|---|---|
| `findings` | list of `rule_id`, `severity`, `path`, `line` (number or `None`), `evidence`, `reason`, `recommendation`. `rule_name`, `category`, `confidence` and `id` are filled in from `RULES` if left out |
| `suppressed` | matches set aside as false positives: `rule_id`, `path`, `line`, `reason` |
| `score` | `value` (0 to 100), `raw_points`, `level` (`low`, `medium`, `high` or `critical`), `breakdown` (list of `rule_id`, `severity`, `hits`, `counted`, `points`), `recommended_action`, `method` |
| `stages` | `indicators`, `checks` and `score`, each with `key`, `name`, `status` (`passed`, `failed` or `skipped`), `ms`, `detail` |

Mask the evidence. Never put a full password, key or token in it. For example
`admin_password=Su****** (16 chars)`.

## If something goes wrong

If `analyse` raises an error, takes more than 120 seconds, or returns something
missing or out of range, the scan is saved as `failed` with code `FL-ENG-001`.
The details go to the server log only.

## Trying it

1. Add `engine/__init__.py`.
2. Run `python -m backend`. The startup log should say `Engine: firmwarelens-engine`.
3. Upload your test zips on the "Analyse a snapshot" page.
