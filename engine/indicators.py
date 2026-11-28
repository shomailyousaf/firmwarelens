"""FR-3: entropy and strings (Member B).  Rules ENT-001, STR-001, STR-002.

Entropy is how random a file's bytes are, from 0 to 8 bits per byte. Packed or encrypted
programs sit close to 8; normal programs and text are far lower. The backend already measured
it for every file, so this module only decides what counts as suspicious.

Every match that is set aside as harmless goes in `suppressed` with the reason, so a reader
can see what was ignored and why. Nothing is dropped silently.
"""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from .common import (BINARY_TYPES, KNOWN_COMPRESSED, TEXT_TYPES, is_comment, make_finding,
                     make_suppressed, numbered_lines, printable_strings, read_file)

# four numbers with dots between them, not part of a longer number or word (1.2.3.4.5, v1.2.3.4)
_IP = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\w|\.\d)", re.ASCII)
_URL = re.compile(r"http://[^\s\"'<>`)\]\\|]+", re.IGNORECASE)
# "version", "app_version", "FW_VER" and "appVersion" count as labels; "server" and "prev" do not
_VERSION_LABEL = re.compile(
    r"(?:(?i:(?<![a-z])(?:version|ver|release|rev|build|fw|firmware))"
    r"|(?<=[a-z])(?:Version|Ver|Release|Rev|Build|Firmware))[\s:=_\"'-]*$")

_DOC_DOMAINS = ("example.com", "example.net", "example.org")
_DOC_SUFFIXES = (".example", ".test", ".invalid", ".localhost", ".local", ".localdomain")
_NAMESPACE_HOSTS = {"www.w3.org", "schemas.xmlsoap.org", "purl.org", "schemas.microsoft.com", "ns.adobe.com"}

BINARY_URL_LIMIT = 5        # most distinct URLs listed per program, so one big file can't flood a report


def _clean_url(raw: str) -> str:
    return raw.rstrip(".,;:!?")


def _url_parts(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _shown_url(url: str) -> str:
    """The URL as evidence, with a password in it masked and a long one cut short."""
    parts = _url_parts(url)
    if parts is not None and parts.password:
        url = url.replace(f":{parts.password}@", ":******@", 1)
    return url if len(url) <= 200 else url[:200] + "..."


def _url_set_aside_reason(url: str) -> str | None:
    parts = _url_parts(url)
    host = (parts.hostname if parts else None) or ""
    if not host:
        return None
    if host == "localhost" or host in _DOC_DOMAINS or host.endswith(tuple("." + d for d in _DOC_DOMAINS)) \
            or host.endswith(_DOC_SUFFIXES):
        return f"{host} is a documentation or local address"
    try:
        if ipaddress.ip_address(host).is_loopback:
            return f"{host} is a documentation or local address"
    except ValueError:
        pass
    if host in _NAMESPACE_HOSTS:
        return f"{host} is an XML namespace name, not a network request"
    return None


def _entropy_rule(inventory: list, config: dict, findings: list, suppressed: list) -> None:
    threshold = float(config["entropy_threshold"])
    minimum = int(config["entropy_min_bytes"])
    for item in inventory:
        if item["entropy"] < threshold or item["size"] < minimum:
            continue
        kind = item["type"]
        if kind in KNOWN_COMPRESSED:
            suppressed.append(make_suppressed(
                "ENT-001", item["path"], None, f"{kind} files are compressed, so high entropy is expected"))
        elif kind in BINARY_TYPES:      # text can never get this random, so it is never called "packed"
            findings.append(make_finding(
                "ENT-001", item["path"], None,
                f"entropy {item['entropy']:.2f} bits/byte over {item['size']} bytes",
                f"Entropy {item['entropy']:.2f} is at or above the threshold {threshold:.2f} "
                "and the file is not a known compressed format.",
                "Identify the packer or encryption before trusting the file."))


def _check_ips(path: str, number: int, line: str, commented: bool, findings: list, suppressed: list) -> None:
    seen = set()
    for match in _IP.finditer(line):
        octets = [int(part) for part in match.groups()]
        if any(octet > 255 for octet in octets) or match.group(0) in seen:
            continue
        seen.add(match.group(0))
        address = ipaddress.IPv4Address(".".join(str(octet) for octet in octets))
        text = match.group(0)
        if commented:
            suppressed.append(make_suppressed("STR-001", path, number, "the line is a comment"))
        elif not address.is_global or address.is_multicast:
            suppressed.append(make_suppressed(
                "STR-001", path, number, f"{text} is a private, local or reserved address"))
        elif _VERSION_LABEL.search(line[:match.start()]):
            suppressed.append(make_suppressed("STR-001", path, number, f"{text} follows a version label"))
        else:
            findings.append(make_finding(
                "STR-001", path, number, text,
                f"The file contains the fixed public address {text}.",
                "Use a configurable server name or setting, and check that the address belongs to you."))


def _check_urls(path: str, number: int | None, text: str, commented: bool, findings: list,
                suppressed: list, seen: set | None = None) -> None:
    for match in _URL.finditer(text):
        url = _clean_url(match.group(0))
        if seen is not None:
            if url in seen:
                continue
            seen.add(url)
        why = "the line is a comment" if commented else _url_set_aside_reason(url)
        if why:
            suppressed.append(make_suppressed("STR-002", path, number, why))
        else:
            findings.append(make_finding(
                "STR-002", path, number, _shown_url(url),
                "The address uses http://, so traffic to it is not encrypted.",
                "Prefer HTTPS for update and telemetry endpoints."))


def run(root: Path, config: dict, inventory: list, disabled: set) -> dict:
    """Returns findings, suppressed, and how many files were read, cut short or could not be read."""
    findings: list[dict] = []
    suppressed: list[dict] = []
    threshold = float(config["entropy_threshold"])
    scanned = truncated = 0
    unreadable: list[str] = []

    if "ENT-001" not in disabled:
        _entropy_rule(inventory, config, findings, suppressed)

    want_ip = "STR-001" not in disabled
    want_url = "STR-002" not in disabled
    if want_ip or want_url:
        for item in inventory:
            path, kind = item["path"], item["type"]
            if item["category"] == "manifest":
                continue
            is_text = kind in TEXT_TYPES
            is_program = kind in BINARY_TYPES and item["entropy"] < threshold   # packed data has no readable text
            if not (is_text or is_program):
                continue
            loaded = read_file(root, path)
            if loaded is None:
                unreadable.append(path)
                continue
            data, cut = loaded
            scanned += 1
            truncated += cut

            if is_text:
                config_like = kind == "script" or item["category"] in ("config", "startup")
                for number, line in numbered_lines(data):
                    if not line.strip():
                        continue
                    commented = config_like and is_comment(line)
                    if want_ip:
                        _check_ips(path, number, line, commented, findings, suppressed)
                    if want_url:
                        _check_urls(path, number, line, commented, findings, suppressed)
            elif want_url:
                seen: set[str] = set()
                for text in printable_strings(data):
                    if len(seen) >= BINARY_URL_LIMIT:
                        break
                    _check_urls(path, None, text, False, findings, suppressed, seen)

    return {"findings": findings, "suppressed": suppressed, "scanned": scanned,
            "truncated": truncated, "unreadable": unreadable}