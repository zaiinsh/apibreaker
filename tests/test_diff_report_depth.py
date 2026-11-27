"""Depth tests: semantic diff / PII / timing / confidence (GROUP 6),
CVSS v3.1 calculator, guidance mapping + enrichment, report comparison,
and executive-summary rendering in all three report formats."""
import json

from apipentest.core.diff import (
    confidence_from_signals, is_significant_delay, luhn_ok, semantic_diff,
    similarity_for, timing_stats, value_pii_scan,
)
from apipentest.core.models import Finding
from apipentest.report.cvss import base_score, severity_for
from apipentest.report.guidance import (
    build_repro_curl, enrich_finding, lookup,
)
from apipentest.report.compare import compare_reports, diff_findings
from apipentest.report import html_report, json_report, markdown_report

JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
       ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
       ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")


# ---------------------------------------------------------------- diff depth
def test_semantic_diff_added_removed_changed():
    a = json.dumps({"id": 1, "name": "a", "old_field": "x", "keep": 5})
    b = json.dumps({"id": 1, "name": "b", "new_field": "y", "keep": 5})
    d = semantic_diff(a, b)
    assert d["added"] == {"new_field": "y"}
    assert d["removed"] == {"old_field": "x"}
    assert d["changed"] == {"name": {"from": "a", "to": "b"}}


def test_semantic_diff_sensitive_and_pii_classification():
    a = json.dumps({"id": 1})
    b = json.dumps({"id": 1, "access_token": "t0k", "card": "4111111111111111",
                    "contact": "victim@example.com", "jwt": JWT})
    d = semantic_diff(a, b)
    assert "token" in d["sensitive_added"]
    assert "card" in d["pii"] and "card_number" in d["pii"]["card"]
    assert "email" in d["pii"]["contact"]
    assert "jwt" in d["pii"]["jwt"]


def test_semantic_diff_non_json():
    d = semantic_diff("not json", '{"a": 1}')
    assert d["added"] == {} and d["pii"] == {}


def test_luhn():
    assert luhn_ok("4111111111111111") is True
    assert luhn_ok("5500005555555559") is True
    assert luhn_ok("4111111111111112") is False
    assert luhn_ok("1234567890123") is False
    assert luhn_ok("42") is False


def test_value_pii_scan():
    text = (f"mail me at jane.doe@example.com, card 4111111111111111, "
            f"ssn 123-45-6789, token {JWT}, key AKIAIOSFODNN7EXAMPLE")
    kinds = [k for k, _ in value_pii_scan(text)]
    assert "email" in kinds
    assert "card_number" in kinds
    assert "ssn" in kinds
    assert "jwt" in kinds
    assert "aws_access_key" in kinds
    # samples are redacted: no full secret leaks into the sample
    samples = " ".join(s for _, s in value_pii_scan(text))
    assert "4111111111111111" not in samples
    assert "jane.doe" not in samples
    assert "123-45-6789" not in samples


def test_value_pii_scan_hashes_and_clean():
    hits = value_pii_scan('{"h": "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"}')
    assert any(k == "password_hash_bcrypt" for k, _ in hits)
    assert value_pii_scan('{"id": 1, "name": "bob"}') == []


def test_similarity_for_json_field_aware():
    a = '{"id": 1, "name": "alice", "role": "user"}'
    b = '{"id": 2, "name": "alice", "role": "user"}'
    s = similarity_for("application/json", a, b)
    assert 0.5 < s < 1.0  # same fields, 2/3 values equal
    assert similarity_for("application/json", a, a) == 1.0


def test_similarity_for_text_and_short():
    assert similarity_for("text/html", "<p>hello world</p>", "<p>hello world</p>") == 1.0
    assert similarity_for("application/octet-stream", "x" * 100, "x" * 50) == 0.5
    assert similarity_for("", "", "") == 1.0


def test_timing_stats():
    st = timing_stats([1.0, 2.0, 3.0, 4.0])
    assert st["n"] == 4
    assert st["median"] == 2.5
    assert st["mean"] == 2.5
    assert abs(st["stdev"] - 1.2909944487358056) < 1e-9
    assert st["mad"] == 1.0
    assert timing_stats([])["n"] == 0


def test_is_significant_delay():
    base = [0.10, 0.11, 0.09, 0.10]
    assert is_significant_delay(base, [0.55, 0.6, 0.5], min_ratio=3.0) is True
    assert is_significant_delay(base, [0.12, 0.1, 0.11], min_ratio=3.0) is False
    assert is_significant_delay([], [1.0]) is False


def test_confidence_from_signals_oast_confirmed():
    level, score, reasons = confidence_from_signals({"oast_hit": True})
    assert level == "confirmed"
    assert score == 0.55
    assert any("oast" in r for r in reasons)


def test_confidence_from_signals_thresholds():
    # lone status match is NOT proof
    level, score, _ = confidence_from_signals({"status_match": True})
    assert level == "needs-review" and score == 0.10
    # confirmation + sensitive data -> likely
    level, score, _ = confidence_from_signals(
        {"confirmation_passed": True, "sensitive_data_present": True})
    assert level == "likely" and abs(score - 0.40) < 1e-9
    # status + near-identical body still only needs-review (<0.30)
    level, score, _ = confidence_from_signals(
        {"status_match": True, "body_similarity": 0.9})
    assert level == "needs-review"
    # error fingerprint + confirmation + similarity -> confirmed
    level, _, _ = confidence_from_signals(
        {"confirmation_passed": True, "error_fingerprint": True,
         "body_similarity": 1.0, "status_match": True})
    assert level == "confirmed"
    assert confidence_from_signals({})[0] == "needs-review"


# ---------------------------------------------------------------------- cvss
def test_cvss_known_vectors():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0


def test_cvss_scope_changed_vectors():
    # Log4Shell vector (scope changed, max impact) -> 10.0
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    # classic reflected-XSS-with-scope-change vector -> 6.1
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    # same with PR:L -> 5.4
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4


def test_cvss_bare_vector_and_severity_bands():
    assert base_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert severity_for(9.8) == "critical"
    assert severity_for(7.5) == "high"
    assert severity_for(5.3) == "medium"
    assert severity_for(3.1) == "low"
    assert severity_for(0.0) == "info"


# ------------------------------------------------------------------ guidance
def test_guidance_mapping_bola_sqli_nosql_ssrf():
    g = lookup("bola", "BOLA: other user's object accessible")
    assert g["cwe"] == "CWE-639"
    assert g["vector"].startswith("CVSS:3.1/")
    assert "ownership" in g["remediation_detail"].lower()

    g = lookup("injection", "SQL injection (error-based)")
    assert g["cwe"] == "CWE-89"
    assert "parameter" in g["remediation_detail"].lower()

    g = lookup("injection", "Possible NoSQL injection")
    assert g["cwe"] == "CWE-943"

    g = lookup("ssrf", "SSRF confirmed via OAST callback")
    assert g["cwe"] == "CWE-918"
    assert g["vector"].startswith("CVSS:3.1/")
    assert g["remediation"]


def test_guidance_mapping_more_classes():
    assert lookup("authn", "JWT accepts 'alg:none'")["cwe"] == "CWE-347"
    assert lookup("authn", "JWT signed with weak/guessable secret")["cwe"] == "CWE-798"
    assert lookup("authn", "Expired JWT accepted")["cwe"] == "CWE-613"
    assert lookup("bfla", "BFLA: admin function accessible to low-priv role")["cwe"] == "CWE-863"
    assert lookup("bopla", "Mass assignment: privileged fields accepted")["cwe"] == "CWE-915"
    assert lookup("misconfig", "CORS: wildcard with credentials")["cwe"] == "CWE-942"
    assert lookup("misconfig", "Missing security headers")["cwe"] == "CWE-693"
    assert lookup("resource", "No rate limiting detected on endpoint")["cwe"] == "CWE-770"
    assert lookup("graphql", "GraphQL introspection enabled")["cwe"] == "CWE-200"
    assert lookup("injection", "Possible SSTI (expression evaluated)")["cwe"] == "CWE-94"
    assert lookup("inventory", "Undocumented endpoint discovered: /v0/x")["cwe"] == "CWE-1059"


def test_guidance_all_13_checks_have_content():
    for check in ("bola", "authn", "bopla", "resource", "bfla", "business",
                  "ssrf", "misconfig", "inventory", "consumption",
                  "injection", "graphql", "nuclei"):
        g = lookup(check, "")
        assert g["remediation"], check
        assert g["remediation_detail"], check


def test_enrich_finding_fills_empty_fields():
    f = Finding(check="bola", owasp="API1:2023",
                title="BOLA: other user's object accessible",
                severity="high", endpoint="GET /api/users/2",
                description="d")
    assert f.cwe == "" and f.cvss == {} and f.repro_curl == ""
    enrich_finding(f, "http://127.0.0.1:8901")
    assert f.cwe == "CWE-639"
    assert f.cvss["score"] == base_score(f.cvss["vector"])
    assert f.cvss["score"] > 0
    assert "curl" in f.repro_curl
    assert "http://127.0.0.1:8901/api/users/2" in f.repro_curl
    assert f.remediation


def test_enrich_finding_never_overwrites():
    f = Finding(check="bola", title="t", severity="high",
                endpoint="GET /x", cwe="CWE-999",
                cvss={"score": 1.2, "vector": "custom", "rationale": "mine"},
                repro_curl="curl http://preset", remediation="keep me")
    enrich_finding(f, "http://t")
    assert f.cwe == "CWE-999"
    assert f.cvss["score"] == 1.2
    assert f.repro_curl == "curl http://preset"
    assert f.remediation == "keep me"


def test_repro_curl_from_evidence_redacts_tokens():
    f = Finding(check="bola", title="t", endpoint="GET /api/users/2",
                evidence={"request": {
                    "method": "GET", "url": "http://h/api/users/2",
                    "headers": {"Authorization": "Bearer secrettoken123",
                                "Accept": "application/json"}}})
    curl = build_repro_curl(f, "http://ignored")
    assert curl.startswith("curl -sk -X GET")
    assert "http://h/api/users/2" in curl
    assert "secrettoken123" not in curl
    assert "<REDACTED>" in curl
    assert "Accept: application/json" in curl


def test_repro_curl_from_endpoint_when_no_evidence():
    f = Finding(check="ssrf", title="t", endpoint="POST /api/fetch")
    curl = build_repro_curl(f, "https://api.example.com/")
    assert "-X POST" in curl
    assert "https://api.example.com/api/fetch" in curl


# ------------------------------------------------------------------- compare
def _doc(fs, target="http://t"):
    return {"product": "APIBreaker", "version": "2.0.0",
            "meta": {"target": target},
            "findings": fs}


def _fd(check, title, endpoint, sev="high"):
    return {"check": check, "title": title, "endpoint": endpoint,
            "severity": sev, "confidence": "confirmed"}


def test_compare_reports_new_fixed_persistent():
    old = _doc([_fd("bola", "A", "GET /1"), _fd("ssrf", "B", "GET /2"),
                _fd("authn", "C", "GET /3")])
    new = _doc([_fd("ssrf", "B", "GET /2"), _fd("authn", "C", "GET /3"),
                _fd("injection", "D", "GET /4", "critical")])
    out = compare_reports(old, new)
    assert [f["title"] for f in out["new"]] == ["D"]
    assert [f["title"] for f in out["fixed"]] == ["A"]
    assert sorted(f["title"] for f in out["persistent"]) == ["B", "C"]
    s = out["summary"]
    assert s["new"] == 1 and s["fixed"] == 1 and s["persistent"] == 2
    assert s["old_total"] == 3 and s["new_total"] == 3
    assert s["new_critical"] == 1
    pers = {f["title"]: f for f in out["persistent"]}
    assert pers["B"]["previous"]["confidence"] == "confirmed"


def test_diff_findings_empty_and_identical():
    out = diff_findings([], [])
    assert out["summary"]["new"] == 0
    same = [_fd("bola", "A", "GET /1")]
    out = diff_findings(same, same)
    assert out["summary"]["persistent"] == 1
    assert out["new"] == [] and out["fixed"] == []


# ------------------------------------------------------------------- reports
def _findings():
    return [
        Finding(check="injection", owasp="API8:2023",
                title="SQL injection (error-based)", severity="critical",
                confidence="confirmed", endpoint="GET /api/items?id=1",
                description="error-based sqli"),
        Finding(check="bola", owasp="API1:2023",
                title="BOLA: other user's object accessible",
                severity="high", confidence="confirmed",
                endpoint="GET /api/users/2", description="bola"),
    ]


_SUMMARY = {"findings": 2, "requests_sent": 10, "endpoints_tested": 3,
            "by_severity": {"critical": 1, "high": 1},
            "by_owasp": {"API8:2023": 1, "API1:2023": 1}}
_META = {"target": "http://127.0.0.1:8901", "timestamp": "2026-10-20"}


def test_json_report_executive_summary():
    doc = json.loads(json_report.build(_findings(), _SUMMARY, _META))
    ex = doc["executive_summary"]
    assert ex["risk_posture"] == "Critical"
    assert ex["max_cvss"] == 9.8
    assert ex["totals"]["findings"] == 2
    assert ex["coverage"]["API1:2023"]["findings"] == 1
    top = ex["top_findings"]
    assert top[0]["title"].startswith("SQL injection")
    f0 = doc["findings"][0]
    assert f0["cvss"]["score"] == 9.8 and f0["cwe"] == "CWE-89"
    assert f0["repro_curl"].startswith("curl")
    assert f0["remediation_detail"]


def test_markdown_report_executive_summary():
    md = markdown_report.build(_findings(), _SUMMARY, _META)
    assert "## Executive Summary" in md
    assert "Risk posture: Critical" in md
    assert "CVSS" in md and "CWE-89" in md
    assert "```bash" in md and "curl" in md


def test_html_report_executive_summary_and_cvss():
    page = html_report.build(_findings(), _SUMMARY, _META)
    assert "Executive Summary" in page
    assert "CVSS 9.8" in page
    assert "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" in page
    assert "CWE-639" in page
    assert "OWASP API Top 10 (2023) coverage" in page
    assert "@media print" in page
    assert "curl -sk" in page


def test_reports_handle_empty_findings():
    for mod in (json_report, markdown_report, html_report):
        out = mod.build([], {"findings": 0}, _META)
        assert out
    doc = json.loads(json_report.build([], {}, _META))
    assert doc["executive_summary"]["risk_posture"] == "Low"
