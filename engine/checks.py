"""FR-4: secret, credential, configuration, startup and manifest checks (Member B).

Rules: SEC-001, SEC-002, SEC-003, CRED-001, CRED-002, CFG-001, CFG-002, CFG-003,
       START-001, START-002, START-003, MAN-001, MAN-002.

How it works, in short:
  1. Manifest rules compare the SHA-256 the backend measured with the one manifest.json declares.
  2. Every readable file is read once (never run). Text files are checked line by line; programs
     are checked through the readable strings inside them, like the Unix `strings` tool.
  3. Some checks only apply to certain files: shadow/passwd (accounts), sshd_config, inetd.conf
     and startup scripts.

Two promises:
  * Evidence is always masked. A password, key or token never appears in a finding in full.
  * A match that is harmless goes to `suppressed` with the reason. Nothing is dropped silently.
"""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from .common import (BINARY_TYPES, TEXT_TYPES, is_comment, make_finding, make_suppressed,
                     numbered_lines, printable_strings, read_file)

BINARY_HIT_LIMIT = 5        # most hits listed per rule inside one program, so one big file can't flood a report

# ------------------------------------------------------------------------------------ wording
# reason and recommendation shown for each rule (same wording as the pages' sample data).
WORDING = {
    "SEC-001": ("A PEM private key header was found.",
                "Remove the key and rotate it. Every device with this image shares it."),
    "SEC-002": ("'{name}' is assigned a literal value in the image.",
                "Move the secret out of the image and rotate it."),
    "SEC-003": ("The string has the format of a cloud access key id.",
                "Revoke the key and issue per-device credentials."),
    "CRED-001": ("Account '{name}' has an empty password field.",
                 "Lock the account or set a unique password at provisioning."),
    "CRED-002": ("Account '{name}' uses {what} password hash.",
                 "Use SHA-512 or yescrypt hashes and unique per-device passwords."),
    "CFG-001": ("Root can sign in over SSH with a password.",
                "Set PermitRootLogin to no or prohibit-password."),
    "CFG-002": ("SSH accepts accounts that have no password.",
                "Set PermitEmptyPasswords to no."),
    "CFG-003": ("inetd starts a telnet service, which sends passwords in clear text.",
                "Remove the telnet entry; use SSH if remote access is needed."),
    "START-001": ("The script opens a remote shell every time the device boots.",
                  "Remove the line from the startup script."),
    "START-002": ("The script downloads a file and runs it at boot.",
                  "Remove the line. Code should only come from the signed image."),
    "START-003": ("The script runs a program from a folder any process can write to.",
                  "Run programs only from read-only parts of the image."),
    "MAN-001": ("The file's SHA-256 does not match the manifest, so it changed after the manifest was made.",
                "Find out why the file changed after the manifest was written."),
    "MAN-002": ("The firmware contains a file that manifest.json does not declare.",
                "Check where the file came from and add it to the manifest if it is genuine."),
}


def _finding(rule_id: str, path: str, line: int | None, evidence: str, **fill) -> dict:
    reason, recommendation = WORDING[rule_id]
    return make_finding(rule_id, path, line, evidence, reason.format(**fill), recommendation)


# ------------------------------------------------------------------------------------ masking

def mask_value(name: str, value: str) -> str:
    """name=Su****** (16 chars): the first two characters, six stars, then the length."""
    shown = value[:min(2, len(value) - 1)]          # never the whole value, even a very short one
    return f"{name}={shown}****** ({len(value)} chars)"


def mask_key(key: str) -> str:
    """AKIAFAKETESTKEY01234 -> AKIA************1234 (first 4 and last 4 characters stay)."""
    return key[:4] + "*" * (len(key) - 8) + key[-4:]


def _shorten(text: str) -> str:
    text = text.strip()
    return text if len(text) <= 200 else text[:200] + "..."


# ------------------------------------------------------------------------------------ SEC-001/2/3

_PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")

_AWS_KEY = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
_AWS_DOC_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE", "ASIAIOSFODNN7EXAMPLE"}

# name = value, where the name ends in password / passwd / secret / token / api key
# (so password_file=/etc/x and max_token_length=5 are not matched)
_SECRET = re.compile(
    r"""(?P<key>[A-Za-z0-9_.-]*?(?:password|passwd|secret[_-]?key|secret|token|api[_-]?key))"""
    r"""["']?\s*[:=]\s*(?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<bare>[^\s"']*))""",
    re.IGNORECASE)

_PLACEHOLDER_WORDS = {"changeme", "changeit", "password", "passwd", "secret", "token", "apikey", "null",
                      "none", "nil", "true", "false", "yes", "no", "on", "off", "0", "1", "todo", "tbd",
                      "example", "sample", "dummy"}
_PLACEHOLDER_START = ("your", "replace", "insert", "enter", "put")


def _is_placeholder(value: str) -> bool:
    """CHANGE_ME, <your-token-here>, YOUR_API_KEY, ${PASSWORD}, $PASS, ****, true ... are not real secrets."""
    if value[0] in "$%<{":
        return True
    plain = value.lower().replace("_", "").replace("-", "").replace(" ", "")
    if plain in _PLACEHOLDER_WORDS or plain.startswith(_PLACEHOLDER_START):
        return True
    return set(plain) <= set("x*#.")


def _check_secret_assignments(path: str, number: int, line: str, commented: bool,
                              findings: list, suppressed: list) -> None:
    for match in _SECRET.finditer(line):
        name = match.group("key").lstrip("-.")
        value = next(part for part in (match.group("dq"), match.group("sq"), match.group("bare"))
                     if part is not None)
        if not value:
            continue                                   # nothing assigned, so nothing hard-coded
        if commented:
            suppressed.append(make_suppressed("SEC-002", path, number, "the line is a comment"))
        elif _is_placeholder(value):
            suppressed.append(make_suppressed(
                "SEC-002", path, number, f"'{name}' is set to a placeholder, not a real value"))
        else:
            findings.append(_finding("SEC-002", path, number, mask_value(name, value), name=name))


def _check_cloud_keys(path: str, number: int | None, text: str, findings: list, suppressed: list,
                      seen: set | None = None) -> None:
    for match in _AWS_KEY.finditer(text):
        key = match.group(0)
        if seen is not None:
            if key in seen:
                continue
            seen.add(key)
        if key in _AWS_DOC_EXAMPLES or key.endswith("EXAMPLE"):
            suppressed.append(make_suppressed("SEC-003", path, number, "the key is a published documentation example"))
        else:
            findings.append(_finding("SEC-003", path, number, mask_key(key)))


def _check_private_key(path: str, number: int | None, text: str, findings: list,
                       seen: set | None = None) -> None:
    for match in _PRIVATE_KEY.finditer(text):
        if seen is not None:
            if match.group(0) in seen:
                continue
            seen.add(match.group(0))
        findings.append(_finding("SEC-001", path, number, match.group(0)))      # the header only, never key data


# ------------------------------------------------------------------------------------ CRED-001/2

ACCOUNT_FILES = {"passwd", "shadow", "master.passwd", "passwd-", "shadow-"}
_DES_HASH = re.compile(r"^[./0-9A-Za-z]{13}$")


def _check_accounts(path: str, lines: list, want: set, findings: list) -> None:
    for number, line in lines:
        if not line.strip() or is_comment(line):
            continue
        fields = line.split(":")
        if len(fields) < 2 or not fields[0]:
            continue
        user, secret = fields[0], fields[1]
        if secret == "":
            if "CRED-001" in want:
                findings.append(_finding("CRED-001", path, number, f"{user}:<empty>", name=user))
        elif "CRED-002" in want:
            if secret.startswith(("$1$", "$apr1$")):
                prefix = "$" + secret.split("$")[1] + "$"
                findings.append(_finding("CRED-002", path, number, f"{user}:{prefix}******", name=user, what="an MD5"))
            elif _DES_HASH.match(secret):
                findings.append(_finding("CRED-002", path, number, f"{user}:{secret[:2]}******", name=user, what="a DES"))


# ------------------------------------------------------------------------------------ CFG-001/2/3

def _setting(text: str) -> tuple[str, str]:
    """'PermitRootLogin yes' or 'PermitRootLogin=yes' -> ('permitrootlogin', 'yes')."""
    parts = re.split(r"[\s=]+", text.strip(), maxsplit=1)
    value = parts[1].split("#")[0].strip().strip("\"'").lower() if len(parts) > 1 else ""
    return parts[0].lower(), value


def _check_sshd(path: str, lines: list, want: set, findings: list, suppressed: list) -> None:
    rules = {"permitrootlogin": "CFG-001", "permitemptypasswords": "CFG-002"}
    for number, line in lines:
        if not line.strip():
            continue
        commented = is_comment(line)
        key, value = _setting(line.strip().lstrip("#"))
        rule_id = rules.get(key)
        if rule_id is None or rule_id not in want or value != "yes":
            continue
        if commented:
            suppressed.append(make_suppressed(rule_id, path, number, "the line is a comment"))
        else:
            findings.append(_finding(rule_id, path, number, _shorten(line)))


def _check_inetd(path: str, lines: list, findings: list, suppressed: list) -> None:
    for number, line in lines:
        if not line.strip():
            continue
        commented = is_comment(line)
        words = line.strip().lstrip("#").split()
        if words and (words[0].lower() == "telnet"
                      or any(PurePosixPath(word).name in ("telnetd", "in.telnetd") for word in words)):
            if commented:
                suppressed.append(make_suppressed("CFG-003", path, number, "the line is a comment"))
            else:
                findings.append(_finding("CFG-003", path, number, _shorten(line)))


# ------------------------------------------------------------------------------------ START-001/2/3

# "a command starts here": the start of the line, after ; & | ( or `, or after exec / nohup / sh / then ...
# This is why `[ -x /usr/sbin/telnetd ]` and `chmod +x /tmp/agent` are not treated as running a program.
_CMD = r"(?:^|[;&|(`]|\b(?:exec|nohup|busybox|sudo|sh|bash|ash|then|do|else)\b)\s*"
_PATHPREFIX = r"(?:/\S*?/)?"
_TELNETD = re.compile(_CMD + _PATHPREFIX + r"(?:in\.)?telnetd\b")
_NETCAT = re.compile(_CMD + _PATHPREFIX + r"(?:nc|ncat|netcat)\b(?P<args>[^;&|`]*)")
_NC_LISTEN = re.compile(r"(?:^|\s)(?:-[A-Za-z]*l[A-Za-z]*|--listen)(?=\s|$)")
_NC_EXEC = re.compile(r"(?:^|\s)(?:-[A-Za-z]*[ec]|--(?:sh-)?exec)(?=\s|$)")
_PIPE_TO_SHELL = re.compile(_CMD + _PATHPREFIX + r"(?:wget|curl)\b[^|;]*\|\s*" + _PATHPREFIX + r"(?:sh|bash|ash|ksh)\b")
_TMP_RUN = re.compile(_CMD + r"(?P<program>/(?:tmp|var/tmp|dev/shm)/[^\s;&|]+)")
_DOWNLOAD = re.compile(_CMD + _PATHPREFIX + r"(?:wget|curl|tftp|ftpget)\b(?P<args>[^;|]*)")
_SAVED_AS = re.compile(r"(?:^|\s)(?:-O|-o|-l)\s*(?P<path>[^\s;&|]+)")
_STARTUP_PATH = re.compile(r"^etc/(?:init\.d/|rc\.d/|rc\d?\.d/|inittab$|rc\.local$|rcS$)")

COMMENTED_OUT = "the line is commented out, so it does not run"


def is_startup_file(item: dict) -> bool:
    return item["category"] == "startup" or bool(_STARTUP_PATH.match(item["path"]))


def _remote_shell(body: str) -> bool:
    if _TELNETD.search(body):
        return True
    match = _NETCAT.search(body)
    return bool(match and _NC_LISTEN.search(match.group("args")) and _NC_EXEC.search(match.group("args")))


def _runs_saved_file(body: str, saved: str) -> bool:
    """Does this line start the downloaded file (directly, or with sh)?"""
    return bool(re.search(_CMD + re.escape(saved) + r"(?![\w./-])", body))


def _check_startup(path: str, lines: list, want: set, findings: list, suppressed: list) -> None:
    downloads: dict[str, tuple[int, str]] = {}        # saved path -> (line number, line)
    reported = set()                                  # (rule, line), so a line is never listed twice

    def hit(rule_id: str, number: int, line: str, commented: bool, **fill) -> None:
        if rule_id not in want or (rule_id, number) in reported:
            return
        reported.add((rule_id, number))
        if commented:
            suppressed.append(make_suppressed(rule_id, path, number, COMMENTED_OUT))
        else:
            findings.append(_finding(rule_id, path, number, _shorten(line), **fill))

    for number, line in lines:
        text = line.strip()
        if not text:
            continue
        commented = is_comment(line)
        body = text.lstrip("#").strip() if commented else text

        if _remote_shell(body):
            hit("START-001", number, text, commented)
        if _PIPE_TO_SHELL.search(body):
            hit("START-002", number, text, commented)
        if _TMP_RUN.search(body):
            hit("START-003", number, text, commented)
        if commented:
            continue

        # download on one line, run on this or a later line
        download = _DOWNLOAD.search(body)
        if download:
            saved = _SAVED_AS.search(download.group("args"))
            if saved and saved.group("path") != "-":
                downloads[saved.group("path")] = (number, text)
        for saved_path, (where, original) in downloads.items():
            if _runs_saved_file(body, saved_path):
                hit("START-002", where, original, False)


# ------------------------------------------------------------------------------------ MAN-001/2

def _manifest_rules(inventory: list, manifest: dict, want: set, findings: list) -> bool:
    """Returns False when there was nothing to compare against."""
    declared = {path: str(digest).lower() for path, digest in (manifest.get("declared_hashes") or {}).items()}
    if not manifest.get("declared") or not declared:
        return False
    for item in inventory:
        path = item["path"]
        if item["category"] == "manifest" or path == "manifest.json":
            continue
        expected = declared.get(path)
        actual = item["sha256"].lower()
        if expected is None:
            if "MAN-002" in want:
                findings.append(_finding("MAN-002", path, None, "not listed in manifest.json"))
        elif expected != actual and "MAN-001" in want:
            findings.append(_finding("MAN-001", path, None, f"declared {expected[:16]}... actual {actual[:16]}..."))
    return True


# ------------------------------------------------------------------------------------ the entry point

ALL_RULES = ("SEC-001", "SEC-002", "SEC-003", "CRED-001", "CRED-002", "CFG-001", "CFG-002", "CFG-003",
             "START-001", "START-002", "START-003", "MAN-001", "MAN-002")


def run(root: Path, config: dict, inventory: list, manifest: dict, disabled: set) -> dict:
    """Returns findings, suppressed, and how many files were read, cut short or could not be read."""
    findings: list[dict] = []
    suppressed: list[dict] = []
    want = {rule for rule in ALL_RULES if rule not in disabled}
    threshold = float(config["entropy_threshold"])
    scanned = truncated = 0
    unreadable: list[str] = []

    manifest_checked = _manifest_rules(inventory, manifest, want, findings)

    for item in inventory:
        path, kind = item["path"], item["type"]
        if item["category"] == "manifest":
            continue
        is_text = kind in TEXT_TYPES
        is_program = kind in BINARY_TYPES and item["entropy"] < threshold      # packed data has no readable text
        if not (is_text or is_program):
            continue
        if is_program and not want & {"SEC-001", "SEC-003"}:
            continue

        loaded = read_file(root, path)
        if loaded is None:
            unreadable.append(path)
            continue
        data, cut = loaded
        scanned += 1
        truncated += cut

        if is_program:
            seen_keys: set[str] = set()
            seen_pem: set[str] = set()
            for text in printable_strings(data):
                if "SEC-001" in want and len(seen_pem) < BINARY_HIT_LIMIT:
                    _check_private_key(path, None, text, findings, seen_pem)
                if "SEC-003" in want and len(seen_keys) < BINARY_HIT_LIMIT:
                    _check_cloud_keys(path, None, text, findings, suppressed, seen_keys)
            continue

        lines = list(numbered_lines(data))
        name = PurePosixPath(path).name.lower()
        if name in ACCOUNT_FILES and want & {"CRED-001", "CRED-002"}:
            _check_accounts(path, lines, want, findings)
        if name == "sshd_config" and want & {"CFG-001", "CFG-002"}:
            _check_sshd(path, lines, want, findings, suppressed)
        if name == "inetd.conf" and "CFG-003" in want:
            _check_inetd(path, lines, findings, suppressed)
        if is_startup_file(item) and want & {"START-001", "START-002", "START-003"}:
            _check_startup(path, lines, want, findings, suppressed)

        config_like = kind == "script" or item["category"] in ("config", "startup")
        for number, line in lines:
            if not line.strip():
                continue
            if "SEC-002" in want:
                _check_secret_assignments(path, number, line, config_like and is_comment(line), findings, suppressed)
            if "SEC-003" in want:
                _check_cloud_keys(path, number, line, findings, suppressed)
            if "SEC-001" in want:
                _check_private_key(path, number, line, findings)

    return {"findings": findings, "suppressed": suppressed, "scanned": scanned, "truncated": truncated,
            "unreadable": unreadable, "manifest_checked": manifest_checked}