from tests.conftest import make_zip


def test_list_is_newest_first_with_paging_and_filters(analyst):
    for i in range(3):
        analyst.upload(make_zip({"f.txt": str(i)}), label=f"Router {i}")
    analyst.upload(make_zip({"../x": "1"}), label="Broken one")
    page = analyst.get("/api/scans?limit=2").json()
    assert page["total"] == 4 and len(page["items"]) == 2 and page["limit"] == 2
    assert page["items"][0]["label"] == "Broken one"
    assert set(page["items"][0]) == {"id", "label", "filename", "sha256", "size_bytes", "uploaded_by", "created_at",
                                     "status", "score", "level", "finding_count", "config_version"}
    assert analyst.get("/api/scans?status=rejected").json()["total"] == 1
    assert analyst.get("/api/scans?level=low").json()["total"] == 3
    assert analyst.get("/api/scans?q=router 1").json()["total"] == 1
    assert analyst.get("/api/scans?q=%25").json()["total"] == 0


def test_stats(analyst):
    analyst.upload(make_zip())
    analyst.upload(make_zip({"../x": "1"}))
    stats = analyst.get("/api/stats").json()
    assert stats == {"total": 2, "completed": 1, "rejected": 1,
                     "by_level": {"low": 1, "medium": 0, "high": 0, "critical": 0}}


def test_meta(analyst):
    meta = analyst.get("/api/meta").json()
    assert meta["engine"]["version"] == "0.1.0-standin"
    assert meta["limits"] == {"max_upload_mb": 20} and meta["config_version"] == 1


def test_unknown_or_malformed_scan_id_is_404(analyst):
    assert analyst.get("/api/scans/" + "0" * 32).status_code == 404
    assert analyst.get("/api/scans/'; DROP TABLE scans;--").status_code == 404
    assert analyst.get("/api/scans").status_code == 200


def test_admin_can_delete_and_it_is_logged(analyst, admin):
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    assert admin.delete(f"/api/scans/{scan_id}").json() == {"ok": True}
    assert analyst.get(f"/api/scans/{scan_id}").status_code == 404
    log = admin.get("/api/admin/audit?event=scan.deleted").json()["items"]
    assert log[0]["target"] == scan_id and log[0]["actor"] == "admin"


def test_json_report(analyst):
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    r = analyst.get(f"/api/scans/{scan_id}/report.json")
    assert r.status_code == 200
    assert r.headers["content-disposition"] == f'attachment; filename="firmwarelens-{scan_id[:8]}.json"'
    body = r.json()
    assert body["report"]["sanitised"] is True and body["report"]["generated_by"] == "analyst"
    assert body["scan"]["id"] == scan_id and body["result"]["status"] == "completed"


def test_pdf_report_for_completed_and_rejected_scans(analyst):
    good = analyst.upload(make_zip()).json()["scan"]["id"]
    bad = analyst.upload(make_zip({"../x": "1"})).json()["scan"]["id"]
    for scan_id in (good, bad):
        r = analyst.get(f"/api/scans/{scan_id}/report.pdf")
        assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
        assert r.content.startswith(b"%PDF")


def test_exports_are_logged(analyst, admin):
    scan_id = analyst.upload(make_zip()).json()["scan"]["id"]
    analyst.get(f"/api/scans/{scan_id}/report.pdf")
    analyst.get(f"/api/scans/{scan_id}/report.json")
    log = admin.get("/api/admin/audit?event=report").json()["items"]
    assert [row["detail"] for row in log] == ["json", "pdf"]
