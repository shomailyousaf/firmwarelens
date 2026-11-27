import os
import sys

import uvicorn


def verify_audit() -> int:
    from . import audit, crypto, settings
    from .db import Store

    store = Store(settings.DEFAULT_DATA_DIR, settings.DEFAULT_KEY_FILE)
    if not store.db_path.exists() or not store.key_file.exists():
        print("No database or keys file yet. Start the server once first.")
        return 1
    store.keys, _ = crypto.load_or_create(store.key_file)
    conn = store.connect()
    try:
        stored = conn.execute("SELECT value FROM meta WHERE key = 'key_check'").fetchone()
        if stored is None or stored["value"] != store.keys.check_value():
            print(f"The keys file {store.key_file} does not belong to this database.")
            return 1
        result = audit.verify(conn)
    finally:
        conn.close()
    if result["ok"]:
        print(f"Audit log OK: all {result['rows_checked']} rows match their HMAC.")
        return 0
    print(f"Audit log CHANGED: row {result['first_bad_id']} does not match. "
          f"{result['rows_checked']} rows before it are fine.")
    return 2


if __name__ == "__main__":
    if sys.argv[1:] == ["verify-audit"]:
        sys.exit(verify_audit())
    uvicorn.run("backend.main:app", host="127.0.0.1", port=int(os.environ.get("FL_PORT", "8000")))
