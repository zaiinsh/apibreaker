"""GUI v2 tests: sqlite persistence roundtrip + app API smoke tests.

No network scans run here; scans are seeded directly through db.py.
"""
import json
import os

import pytest

from apipentest.gui import db as dbmod
from apipentest.gui.app import (create_app, fallback_compare,
                                compare_scans, apply_branding)

pytest.importorskip("fastapi")


@pytest.fixture()
def gdb(tmp_path):
    d = dbmod.init_db(str(tmp_path / "gui.db"))
    yield d
    d.close()


def _seed_scan(gdb, name="P1"):
    p = gdb.create_project(name, target="http://example.test", notes="n")
    scan = gdb.create_scan(p["id"], "http://example.test",
                           {"checks": ["all"], "max_requests": 10})
    return p, scan


def test_db_file_created_on_demand(tmp_path):
    path = str(tmp_path / "deep" / "nested" / "apibreaker.db")
    d = dbmod.init_db(path)
    assert os.path.exists(path)
    d.close()


def test_project_crud_roundtrip(gdb):
    p = gdb.create_project("Shop API", target="http://shop.test", notes="notes")
    assert p["id"] and p["name"] == "Shop API"
    projects = gdb.list_projects()
    assert any(x["id"] == p["id"] for x in projects)
    full = gdb.get_project_with_scans(p["id"])
    assert full["scans"] == []
    assert gdb.delete_project(p["id"]) is True
    assert gdb.get_project(p["id"]) is None


def test_scan_findings_triage_roundtrip(gdb):
    p, scan = _seed_scan(gdb)
    assert scan["status"] == "starting"
    assert scan["config"]["max_requests"] == 10
    gdb.save_endpoints(scan["id"], [
        {"method": "GET", "path": "/api/users/{id}", "source": "openapi",
         "auth_required": True},
        {"method": "POST", "path": "/api/login", "source": "discovery",
         "auth_required": False},
    ])
    eps = gdb.list_endpoints(scan["id"])
    by_path = {e["path"]: e for e in eps}
    assert len(eps) == 2 and by_path["/api/users/{id}"]["auth_required"] is True
    assert by_path["/api/login"]["auth_required"] is False
    gdb.save_findings(scan["id"], [
        {"id": "f1", "check": "bola", "owasp": "API1:2023", "title": "BOLA on user",
         "severity": "critical", "confidence": "confirmed", "endpoint": "GET /api/users/{id}",
         "description": "d", "remediation": "r",
         "evidence": {"original_body": "{...}", "mutated_body": "{...}"},
         "cvss": {"score": 8.6, "vector": "AV:N/..."}, "cwe": "CWE-639",
         "repro_curl": "curl ...", "signals": {"diff": 0.9}},
        {"id": "f2", "check": "authn", "owasp": "API2:2023", "title": "Weak login",
         "severity": "medium", "confidence": "likely", "endpoint": "POST /api/login",
         "description": "d2", "evidence": {}, "cvss": {"score": 5.3}},
    ])
    gdb.update_scan(scan["id"], status="done", finished_at=123.0,
                    summary={"findings": 2})
    row = gdb.get_scan_row(scan["id"])
    assert row["status"] == "done" and row["summary"]["findings"] == 2
    all_f = gdb.list_findings(scan["id"])
    assert len(all_f) == 2
    crit = [f for f in all_f if f["severity"] == "critical"][0]
    assert crit["cvss"]["score"] == 8.6 and crit["cwe"] == "CWE-639"
    assert crit["signals"]["diff"] == 0.9
    assert crit["evidence"]["original_body"] == "{...}"
    assert crit["triage"] == "open"
    # filters
    assert len(gdb.list_findings(scan["id"], severity="medium")) == 1
    assert len(gdb.list_findings(scan["id"], owasp="API2:2023")) == 1
    assert len(gdb.list_findings(scan["id"], confidence="confirmed")) == 1
    assert len(gdb.list_findings(scan["id"], search="BOLA")) == 1
    # triage persists
    gdb.set_triage("f1", scan["id"], "confirmed-tp", note="verified")
    tmap = gdb.get_triage_map(scan["id"])
    assert tmap["f1"]["state"] == "confirmed-tp"
    assert tmap["f1"]["note"] == "verified"
    crit2 = gdb.list_findings(scan["id"], triage_state="confirmed-tp")
    assert len(crit2) == 1 and crit2[0]["id"] == "f1"
    gdb.set_triage("f1", scan["id"], "open")
    assert gdb.get_triage_map(scan["id"])["f1"]["state"] == "open"


def test_branding_and_settings_roundtrip(gdb):
    p, scan = _seed_scan(gdb)
    b = gdb.set_branding(p["id"], client_name="Acme", logo_url="https://x/l.png",
                         color="#123456", report_title="Acme Assessment")
    assert b["client_name"] == "Acme" and b["color"] == "#123456"
    assert gdb.get_branding(p["id"])["report_title"] == "Acme Assessment"
    s = gdb.get_settings()
    assert s["max_requests"] == 5000 and s["allow_destructive"] is False
    s2 = gdb.set_settings({"max_requests": 250, "allow_destructive": True,
                           "bogus_key": 1})
    assert s2["max_requests"] == 250 and s2["allow_destructive"] is True
    assert "bogus_key" not in s2  # only known keys are stored


def test_fallback_compare_shape():
    old = {"findings": [
        {"check": "bola", "title": "BOLA", "endpoint": "GET /u", "severity": "high"},
        {"check": "authn", "title": "weak", "endpoint": "POST /l", "severity": "medium"},
    ], "summary": {}, "meta": {}}
    new = {"findings": [
        {"check": "bola", "title": "BOLA", "endpoint": "GET /u", "severity": "high"},
        {"check": "ssrf", "title": "SSRF", "endpoint": "GET /p", "severity": "critical"},
    ], "summary": {}, "meta": {}}
    r = fallback_compare(old, new)
    assert set(r) == {"new", "fixed", "persistent", "summary"}
    assert len(r["new"]) == 1 and r["new"][0]["check"] == "ssrf"
    assert len(r["fixed"]) == 1 and r["fixed"][0]["check"] == "authn"
    assert len(r["persistent"]) == 1 and r["persistent"][0]["check"] == "bola"
    assert r["summary"] == {"new": 1, "fixed": 1, "persistent": 1,
                            "old_total": 2, "new_total": 2}
    # empty inputs and list-shaped docs also work
    r2 = fallback_compare([], [])
    assert r2["summary"]["new"] == 0
    # compare_scans falls back when report.compare is absent
    r3 = compare_scans(old, new)
    assert r3["summary"]["new"] == 1


def test_apply_branding_postprocess():
    plain = ("<title>APIBreaker Scan Report</title></head><body>"
             '<div class="wrap"><h1>APIBreaker Scan Report</h1><style></style></div>')
    branded = apply_branding(plain, {"client_name": "Acme", "logo_url": "https://x/l.png",
                                     "color": "#123456", "report_title": "Acme Assessment"})
    assert "Acme Assessment" in branded and "Acme" in branded
    assert "https://x/l.png" in branded and "#123456" in branded
    assert "<h1>APIBreaker Scan Report</h1>" not in branded
    # empty branding -> unchanged
    assert apply_branding(plain, {}) == plain
    # bad color sanitized
    bad = apply_branding(plain, {"client_name": "C", "color": "red\";xss"})
    assert "red\";xss" not in bad and "#d92d20" in bad


@pytest.fixture()
def client(tmp_path):
    from fastapi.testclient import TestClient
    app = create_app(db_path=str(tmp_path / "gui.db"))
    c = TestClient(app)
    yield c
    app.state.db.close()


def test_api_info_and_static(client):
    r = client.get("/api/info")
    assert r.status_code == 200
    assert r.json()["product"] == "APIBreaker"
    assert "bola" in r.json()["checks"]
    r = client.get("/")
    assert r.status_code == 200 and "APIBreaker" in r.text
    r = client.get("/static/app.js")
    assert r.status_code == 200 and "refreshDashboard" in r.text
    r = client.get("/static/styles.css")
    assert r.status_code == 200 and ":root" in r.text


def test_api_project_scan_flow(client):
    p = client.post("/api/projects", json={"name": "Shop", "target": "http://t"}).json()
    assert p["id"]
    ps = client.get("/api/projects").json()
    assert any(x["id"] == p["id"] for x in ps)
    detail = client.get(f"/api/projects/{p['id']}").json()
    assert detail["scans"] == [] and detail["branding"]["project_id"] == p["id"]
    scans = client.get(f"/api/projects/{p['id']}/scans").json()
    assert scans == []
    # v1 compat: missing target is a 400
    assert client.post("/api/scan", json={}).status_code == 400
    # unknown ids
    assert client.get("/api/projects/nope").status_code == 404
    assert client.get("/api/scans/nope").status_code == 404


def test_api_triage_compare_report_settings(client):
    state_db = client.app.state.db
    p = client.post("/api/projects", json={"name": "P"}).json()
    # seed scans directly through the app's db
    scan_a = state_db.create_scan(p["id"], "http://t", {"checks": ["all"]})
    scan_b = state_db.create_scan(p["id"], "http://t", {"checks": ["all"]})
    state_db.save_findings(scan_a["id"], [
        {"id": "a1", "check": "bola", "title": "BOLA", "endpoint": "GET /u",
         "severity": "high", "confidence": "confirmed", "owasp": "API1:2023",
         "description": "d", "remediation": "r", "evidence": {}}])
    state_db.save_findings(scan_b["id"], [
        {"id": "b1", "check": "bola", "title": "BOLA", "endpoint": "GET /u",
         "severity": "high", "confidence": "confirmed", "owasp": "API1:2023",
         "description": "d", "remediation": "r", "evidence": {}},
        {"id": "b2", "check": "ssrf", "title": "SSRF", "endpoint": "GET /p",
         "severity": "critical", "confidence": "likely", "owasp": "API7:2023",
         "description": "d", "remediation": "r", "evidence": {}}])
    # triage persists via API
    r = client.post(f"/api/scans/{scan_b['id']}/triage",
                    json={"finding_id": "b1", "action": "confirmed-tp",
                          "note": "verified manually"})
    assert r.status_code == 200 and r.json()["ok"] is True
    d = client.get(f"/api/scans/{scan_b['id']}").json()
    tri = {f["id"]: f["triage"] for f in d["findings"]}
    assert tri["b1"] == "confirmed-tp" and tri["b2"] == "open"
    # compare
    cmp = client.get(f"/api/compare?a={scan_a['id']}&b={scan_b['id']}").json()
    assert cmp["summary"]["persistent"] == 1 and cmp["summary"]["new"] == 1
    # reports regenerate from persisted data
    for fmt, ct in (("json", "application/json"), ("md", "text/markdown"),
                    ("html", "text/html")):
        r = client.get(f"/api/scans/{scan_b['id']}/report?format={fmt}")
        assert r.status_code == 200 and ct in r.headers["content-type"], fmt
    jdoc = json.loads(client.get(
        f"/api/scans/{scan_b['id']}/report?format=json").text)
    assert jdoc["product"] == "APIBreaker" and len(jdoc["findings"]) == 2
    # branded html applies project branding
    client.post(f"/api/projects/{p['id']}/branding",
                json={"client_name": "Acme", "color": "#123456",
                      "report_title": "Acme Assessment"})
    html = client.get(f"/api/scans/{scan_b['id']}/report?format=html").text
    assert "Acme Assessment" in html and "#123456" in html
    # settings roundtrip
    s = client.get("/api/settings").json()
    assert s["max_requests"] == 5000
    s2 = client.post("/api/settings",
                     json={"max_requests": 777, "allow_destructive": False}).json()
    assert s2["max_requests"] == 777
    # v1 compat endpoints
    jobs = client.get("/api/jobs").json()
    assert any(j["id"] == scan_b["id"] for j in jobs)
    job = client.get(f"/api/jobs/{scan_b['id']}").json()
    assert job["status"] == "starting" and len(job["findings"]) == 2
    assert job["triage"]["b1"] == "confirmed-tp"
    assert client.post(f"/api/jobs/{scan_b['id']}/triage",
                       json={"finding_id": "b2", "action": "dismissed-fp"}).status_code == 200
    assert client.get(f"/api/jobs/{scan_b['id']}").json()["triage"]["b2"] == "dismissed-fp"
    # v1 report endpoint regenerates when the file is not on disk yet
    r = client.get(f"/api/report/{scan_b['id']}?format=json")
    assert r.status_code == 200 and "application/json" in r.headers["content-type"]
    assert client.get("/api/report/nope?format=json").status_code == 404


def test_sse_events_endpoint(client):
    state_db = client.app.state.db
    p = client.post("/api/projects", json={"name": "E"}).json()
    scan = state_db.create_scan(p["id"], "http://t", {})
    state_db.update_scan(scan["id"], status="done")
    r = client.get(f"/api/scans/{scan['id']}/events")
    assert r.status_code == 200
    assert "text/event-stream" in r.headers["content-type"]
    assert "event: end" in r.text
    assert client.get("/api/scans/nope/events").status_code == 404
