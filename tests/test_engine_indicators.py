"""FR-3 entropy and strings: rules ENT-001, STR-001, STR-002 (Member B).
The test_t3_* tests are T3 "packed-looking files" in the project's test list."""
import copy

import pytest

import engine
from backend import engine_bridge, settings
from engine import common, indicators
from tests.conftest import make_zip
from tests.engine_helpers import pairs, scan_files, scan_firmware
from testdata import build_testdata as td

ALL_FIRMWARE = list(td.BUILDERS)


INDICATOR_RULES = {"ENT-001", "STR-001", "STR-002"}


def only(result, rule_id):
    return [f for f in result["findings"] if f["rule_id"] == rule_id]


def indicators_only(items):
    """The checks module (step 4) adds its own findings; these tests look at the indicator rules only."""
    return [item for item in items if item["rule_id"] in INDICATOR_RULES]


# ----------------------------------------------------------------------------- T3: packed files

def test_t3_packed_files_are_flagged(tmp_path):
    result = scan_firmware(tmp_path, "packed_sensor")
    assert pairs(result["findings"], with_line=False) == {("ENT-001", "lib/modules/blob.bin"),
                                                          ("ENT-001", "usr/bin/sensord")}
    blob = next(f for f in result["findings"] if f["path"] == "lib/modules/blob.bin")
    assert blob["evidence"] == "entropy 7.98 bits/byte over 12000 bytes"
    assert blob["severity"] == "medium" and blob["line"] is None
    assert "threshold 7.20" in blob["reason"] and blob["recommendation"]


def test_t3_compressed_formats_are_set_aside_with_a_reason(tmp_path):
    result = scan_firmware(tmp_path, "false_positives")
    assert only(result, "ENT-001") == []
    reasons = {s["path"]: s["reason"] for s in result["suppressed"] if s["rule_id"] == "ENT-001"}
    assert reasons == {"usr/share/help.zip": "zip files are compressed, so high entropy is expected",
                       "usr/share/logo.png": "png files are compressed, so high entropy is expected"}


def test_t3_clean_firmware_has_no_packed_files(tmp_path):
    assert only(scan_firmware(tmp_path, "clean_router"), "ENT-001") == []


def test_t3_threshold_comes_from_the_settings(tmp_path):
    assert only(scan_firmware(tmp_path, "packed_sensor", entropy_threshold=8.0), "ENT-001") == []


def test_t3_small_files_are_skipped(tmp_path):
    result = scan_firmware(tmp_path, "packed_sensor", entropy_min_bytes=15000)
    assert [f["path"] for f in only(result, "ENT-001")] == ["usr/bin/sensord"]      # 16400 bytes, blob is 12000


def test_t3_text_is_never_called_packed_even_with_a_low_threshold(tmp_path):
    result = scan_firmware(tmp_path, "clean_router", entropy_threshold=3.0)
    flagged = {f["path"] for f in only(result, "ENT-001")}
    assert flagged == {"bin/busybox", "sbin/httpd"}              # programs at about 3.9, but no text files


def test_a_disabled_rule_does_not_run_and_leaves_no_trace(tmp_path):
    result = scan_firmware(tmp_path, "packed_sensor", disabled_rules=["ENT-001"])
    assert result["findings"] == [] and result["suppressed"] == []


# ----------------------------------------------------------------------------- strings, sample folders

def test_plain_http_url_is_flagged_and_its_reserved_ip_is_set_aside(tmp_path):
    result = scan_firmware(tmp_path, "startup_gateway")
    assert pairs(indicators_only(result["findings"])) == {("STR-002", "etc/init.d/rcS", 5)}
    url = indicators_only(result["findings"])[0]
    assert url["evidence"] == "http://203.0.113.50/update.sh" and url["severity"] == "info"
    assert url["reason"] == "The address uses http://, so traffic to it is not encrypted."
    assert [(s["rule_id"], s["line"], s["reason"]) for s in indicators_only(result["suppressed"])] == [
        ("STR-001", 5, "203.0.113.50 is a private, local or reserved address")]


def test_every_look_alike_in_the_false_positive_folder_is_set_aside(tmp_path):
    result = scan_firmware(tmp_path, "false_positives")
    assert result["findings"] == []
    assert {(s["rule_id"], s["path"], s["line"], s["reason"]) for s in indicators_only(result["suppressed"])} == {
        ("STR-001", "etc/app.conf", 5, "192.168.1.1 is a private, local or reserved address"),
        ("STR-001", "etc/app.conf", 6, "255.255.255.0 is a private, local or reserved address"),
        ("STR-001", "etc/app.conf", 7, "1.2.3.4 follows a version label"),
        ("STR-002", "usr/share/README", 1, "www.example.com is a documentation or local address"),
        ("ENT-001", "usr/share/help.zip", None, "zip files are compressed, so high entropy is expected"),
        ("ENT-001", "usr/share/logo.png", None, "png files are compressed, so high entropy is expected"),
    }


# ----------------------------------------------------------------------------- STR-001 edge cases

@pytest.mark.parametrize("content, expected", [
    ("server=8.8.8.8\n", "8.8.8.8"),
    ("a\r\nserver=8.8.8.8\r\n", "8.8.8.8"),
])
def test_public_ip_is_flagged_on_the_right_line(tmp_path, content, expected):
    result = scan_files(tmp_path, {"etc/net.conf": content})
    (finding,) = only(result, "STR-001")
    assert finding["evidence"] == expected and finding["severity"] == "low"
    assert finding["line"] == content.count("\n", 0, content.index("server")) + 1


@pytest.mark.parametrize("text", [
    "x=999.1.1.1", "x=1.2.3.4.5", "x=v1.2.3.4", "x=1.2.3.4abc", "x=1.2.3", "x=300.300.300.300",
])
def test_things_that_are_not_ip_addresses_are_ignored_silently(tmp_path, text):
    result = scan_files(tmp_path, {"etc/net.conf": text + "\n"})
    assert result["findings"] == [] and result["suppressed"] == []


@pytest.mark.parametrize("text, reason", [
    ("dns=10.0.0.1", "10.0.0.1 is a private, local or reserved address"),
    ("bind=0.0.0.0", "0.0.0.0 is a private, local or reserved address"),
    ("lo=127.0.0.1", "127.0.0.1 is a private, local or reserved address"),
    ("ll=169.254.1.1", "169.254.1.1 is a private, local or reserved address"),
    ("mc=224.0.0.251", "224.0.0.251 is a private, local or reserved address"),
    ("version 1.2.3.4", "1.2.3.4 follows a version label"),
    ("FW_VER: 5.6.7.8", "5.6.7.8 follows a version label"),
])
def test_addresses_that_are_not_public_are_set_aside_with_a_reason(tmp_path, text, reason):
    result = scan_files(tmp_path, {"etc/net.conf": text + "\n"})
    assert result["findings"] == [] and [s["reason"] for s in result["suppressed"]] == [reason]


@pytest.mark.parametrize("label", ["server", "observer", "prev", "rebuild", "proxy_server", "gateway"])
def test_words_that_merely_contain_a_version_word_do_not_hide_a_public_address(tmp_path, label):
    result = scan_files(tmp_path, {"etc/net.conf": f"{label}=8.8.8.8\n"})
    assert [f["evidence"] for f in only(result, "STR-001")] == ["8.8.8.8"]


@pytest.mark.parametrize("label", ["version", "app_version", "appVersion", "FW_VER", "firmware-build", "Release:"])
def test_real_version_labels_are_recognised(tmp_path, label):
    result = scan_files(tmp_path, {"etc/net.conf": f"{label}=8.8.8.8\n"})
    assert result["findings"] == []
    assert [s["reason"] for s in result["suppressed"]] == ["8.8.8.8 follows a version label"]


def test_a_commented_out_address_in_a_config_is_set_aside(tmp_path):
    result = scan_files(tmp_path, {"etc/net.conf": "# server=8.8.8.8\n"})
    assert result["findings"] == []
    assert [s["reason"] for s in result["suppressed"]] == ["the line is a comment"]


def test_the_same_address_twice_on_one_line_is_listed_once(tmp_path):
    result = scan_files(tmp_path, {"etc/net.conf": "a=8.8.8.8 b=8.8.8.8 c=1.1.1.1\n"})
    assert [f["evidence"] for f in only(result, "STR-001")] == ["8.8.8.8", "1.1.1.1"]


# ----------------------------------------------------------------------------- STR-002 edge cases

@pytest.mark.parametrize("url", [
    "http://192.168.1.1/admin",          # a LAN address is still unencrypted
    "http://update.vendor.net/fw.bin",
    "HTTP://Update.Vendor.NET/fw.bin",
])
def test_plain_http_urls_are_flagged(tmp_path, url):
    (finding,) = only(scan_files(tmp_path, {"etc/net.conf": f"url={url}\n"}), "STR-002")
    assert finding["evidence"] == url


@pytest.mark.parametrize("url", [
    "https://update.vendor.net/fw.bin", "ftp://x.net/a", "http:/broken", "http://",
])
def test_other_urls_are_not_plain_http_findings(tmp_path, url):
    assert only(scan_files(tmp_path, {"etc/net.conf": f"url={url}\n"}), "STR-002") == []


@pytest.mark.parametrize("url, host", [
    ("http://localhost:8080/status", "localhost"),
    ("http://127.0.0.1/status", "127.0.0.1"),
    ("HTTP://Example.COM/a", "example.com"),
    ("http://docs.example.org/x", "docs.example.org"),
    ("http://printer.local/x", "printer.local"),
])
def test_documentation_and_local_hosts_are_set_aside(tmp_path, url, host):
    result = scan_files(tmp_path, {"etc/net.conf": f"url={url}\n"})
    assert result["findings"] == []
    url_reasons = [s["reason"] for s in result["suppressed"] if s["rule_id"] == "STR-002"]
    assert url_reasons == [f"{host} is a documentation or local address"]


def test_xml_namespace_urls_are_not_network_requests(tmp_path):
    html = '<html xmlns="http://www.w3.org/1999/xhtml"><body></body></html>\n'
    result = scan_files(tmp_path, {"www/index.html": html})
    assert result["findings"] == []
    assert [s["reason"] for s in result["suppressed"]] == [
        "www.w3.org is an XML namespace name, not a network request"]


def test_a_password_inside_a_url_is_masked_in_the_evidence(tmp_path):
    result = scan_files(tmp_path, {"etc/net.conf": "u=http://admin:hunter2@8.8.8.8/x\n"})
    (finding,) = only(result, "STR-002")
    assert "hunter2" not in finding["evidence"] and finding["evidence"] == "http://admin:******@8.8.8.8/x"


def test_trailing_punctuation_is_not_part_of_the_url(tmp_path):
    (finding,) = only(scan_files(tmp_path, {"README": "Get it at http://update.vendor.net/fw.bin.\n"}), "STR-002")
    assert finding["evidence"] == "http://update.vendor.net/fw.bin"


def test_a_very_long_url_is_cut_short(tmp_path):
    (finding,) = only(scan_files(tmp_path, {"etc/net.conf": "u=http://a.net/" + "x" * 500 + "\n"}), "STR-002")
    assert len(finding["evidence"]) == 203 and finding["evidence"].endswith("...")


def test_urls_inside_programs_are_found_but_listed_at_most_five_times(tmp_path):
    urls = b"\x00".join(f"http://srv{i}.vendor.net/path".encode() for i in range(8))
    program = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x00" + urls + b"\x00"
    result = scan_files(tmp_path, {"usr/bin/updater": program + b"main\x00" * 200})
    found = only(result, "STR-002")
    assert len(found) == indicators.BINARY_URL_LIMIT == 5
    assert {f["line"] for f in found} == {None} and found[0]["evidence"] == "http://srv0.vendor.net/path"


def test_packed_data_is_not_searched_for_text(tmp_path):
    noise = td._noise("x", 4000) + b"http://hidden.vendor.net/x"
    result = scan_files(tmp_path, {"lib/blob.bin": noise}, entropy_threshold=7.0)
    assert only(result, "STR-002") == [] and len(only(result, "ENT-001")) == 1


# ----------------------------------------------------------------------------- robustness

def test_a_missing_file_is_reported_not_fatal(tmp_path):
    entry = {"path": "etc/gone.conf", "size": 10, "sha256": "0" * 64, "type": "text",
             "category": "config", "entropy": 3.0}
    (tmp_path / "snapshot").mkdir()
    result = engine.analyse(tmp_path / "snapshot", copy.deepcopy(settings.DEFAULT_CONFIG), [entry], {})
    assert result["findings"] == []
    assert "1 files could not be read" in result["stages"][0]["detail"]


def test_a_path_that_climbs_out_of_the_folder_is_never_read(tmp_path):
    (tmp_path / "outside.txt").write_text("server=8.8.8.8\n")
    (tmp_path / "snapshot").mkdir()
    assert common.read_file(tmp_path / "snapshot", "../outside.txt") is None


def test_big_files_are_read_only_up_to_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(common, "MAX_READ_BYTES", 100)
    monkeypatch.setattr(indicators, "read_file", lambda root, rel: common.read_file(root, rel, 100))
    result = scan_files(tmp_path, {"etc/net.conf": "x=1\n" * 100 + "server=8.8.8.8\n"})
    assert only(result, "STR-001") == []                        # the address is past the cut-off
    assert "1 large files only partly read" in result["stages"][0]["detail"]


def test_printable_strings_works_like_the_unix_tool():
    data = b"\x00\x01abc\x00hello world\x00AKIAFAKETESTKEY01234\x00\xff\xfe12345\x00"
    assert common.printable_strings(data) == ["hello world", "AKIAFAKETESTKEY01234"]


def test_file_text_counts_lines_like_an_editor():
    assert list(common.numbered_lines(b"a\r\nb\n\nc")) == [(1, "a"), (2, "b"), (3, ""), (4, "c")]


def test_findings_are_sorted_by_file_then_line(tmp_path):
    result = scan_files(tmp_path, {"etc/b.conf": "a=8.8.8.8\n", "etc/a.conf": "x\nb=1.1.1.1\na=8.8.4.4\n"})
    assert [(f["path"], f["line"]) for f in result["findings"]] == [
        ("etc/a.conf", 2), ("etc/a.conf", 3), ("etc/b.conf", 1)]


# ----------------------------------------------------------------------------- contract with the backend

@pytest.mark.parametrize("name", ALL_FIRMWARE)
def test_backend_accepts_what_the_engine_returns(tmp_path, name):
    result = scan_firmware(tmp_path, name)
    cleaned = engine_bridge.normalise(result, engine)            # raises if anything is malformed
    assert len(cleaned["findings"]) == len(result["findings"])
    assert [s["key"] for s in cleaned["stages"]] == ["indicators", "checks", "score"]


def test_the_real_engine_runs_inside_the_real_backend(server, analyst):
    server.app.state.engine = engine
    scan = analyst.upload(make_zip(td.packed_sensor()), name="packed_sensor.zip").json()["scan"]
    assert scan["status"] == "completed" and scan["finding_count"] == 2
    result = analyst.get(f"/api/scans/{scan['id']}").json()["scan"]["result"]
    assert result["engine"]["name"] == "firmwarelens-engine"
    assert {f["rule_id"] for f in result["findings"]} == {"ENT-001"}
    assert result["findings"][0]["rule_name"] == "Packed-looking binary"
    assert [s["key"] for s in result["stages"]] == ["manifest", "inventory", "indicators", "checks", "score", "report"]