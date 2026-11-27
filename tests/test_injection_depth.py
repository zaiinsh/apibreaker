"""Depth tests for the v2 injection engine (no network — fake clients only).

Covers: payload libraries (non-empty, DBMS/engine tags, SSTI unique math),
encoding roundtrips, the pure confirmation helpers (timing / boolean
statistics), and fake-client integration: boolean SQLi confirmed, an
always-identical stub yields NOTHING (FP control), SSTI math evaluation,
and timing confirm/reject driven purely by HttpResponse.elapsed (the stub
never actually sleeps).
"""
import codecs
import re
import urllib.parse

import pytest

from apipentest.checks.base import REGISTRY
from apipentest.checks.injection import InjectionCheck, _Budget, _iter_targets
from apipentest.core.models import (AuthContext, Endpoint, HttpResponse,
                                    ScanConfig, ScanContext)
from apipentest.core.oast import OASTListener
from apipentest.payloads import encodings as ENC
from apipentest.payloads import stats
from apipentest.payloads.cmdi import marker_payloads as cmdi_marker
from apipentest.payloads.cmdi import time_payloads as cmdi_time
from apipentest.payloads.nosqli import (CONTROL_EQ_VALUE, OPERATOR_PROBES,
                                        query_style_params, where_sleep_probe)
from apipentest.payloads.sqli import (BOOLEAN_PAIRS, ERROR_PROBES,
                                      ERROR_SIGNATURES, EXTRACT_PROBES,
                                      ORDER_BY_PROBES, UNION_PROBES,
                                      error_fingerprint)
from apipentest.payloads.sqli import time_payloads as sqli_time
from apipentest.payloads.ssti import (CONFIG_PROBES, random_operands,
                                      ssti_evaluated, ssti_math_probes)
from apipentest.payloads.xss import (classify_reflection_context,
                                     marker_probes as xss_probes)
from apipentest.payloads.xxe import (FORBIDDEN_TECHNIQUES, xxe_payloads)

DBMS_TAGS = {"mysql", "postgres", "mssql", "oracle", "sqlite", "generic"}


# ------------------------------------------------------------- libraries
def test_sqli_library():
    assert len(ERROR_PROBES) >= 6
    for p in ERROR_PROBES:
        assert p.payload and p.technique and p.dbms in DBMS_TAGS
    dbs = {db for db, _rx in ERROR_SIGNATURES}
    assert {"mysql", "postgres", "mssql", "oracle", "sqlite"} <= dbs


def test_sqli_time_payloads_per_dbms():
    tps = sqli_time(3)
    assert len(tps) >= 7
    engines = {p.dbms for p in tps}
    assert {"mysql", "postgres", "mssql", "oracle", "sqlite"} <= engines
    assert all("{sleep}" not in p.payload for p in tps)
    assert any("SLEEP(3)" in p.payload for p in tps)
    assert any("pg_sleep(3)" in p.payload for p in tps)
    assert any("WAITFOR DELAY" in p.payload for p in tps)
    assert any("DBMS_PIPE" in p.payload for p in tps)


def test_sqli_boolean_pairs_and_union():
    assert len(BOOLEAN_PAIRS) >= 3
    for pair in BOOLEAN_PAIRS:
        assert pair.true_suffix and pair.false_suffix
        assert pair.true_suffix != pair.false_suffix
    assert len(UNION_PROBES) == 6
    assert all("UNION SELECT" in p.payload for p in UNION_PROBES)
    assert ORDER_BY_PROBES


def test_error_fingerprint_per_dbms():
    assert error_fingerprint(
        "You have an error in your SQL syntax; check the manual that "
        "corresponds to your MySQL server version") == "mysql"
    assert error_fingerprint("PG::SyntaxError: syntax error at or near") \
        == "postgres"
    assert error_fingerprint("Unclosed quotation mark after the character "
                             "string") == "mssql"
    assert error_fingerprint("ORA-01756: quoted string not properly "
                             "terminated") == "oracle"
    assert error_fingerprint("sqlite3.OperationalError: unrecognized token") \
        == "sqlite"
    assert error_fingerprint("totally benign body") is None
    assert len(EXTRACT_PROBES) >= 3


def test_sqli_readonly_safety():
    """No payload anywhere may write to the database."""
    bad = re.compile(r"(?i)\b(update|delete\s+from|drop\s+table|insert\s+into|"
                     r"truncate|xp_cmdshell)\b")
    for p in list(ERROR_PROBES) + list(UNION_PROBES) + sqli_time(3):
        assert not bad.search(p.payload), p.payload


def test_nosqli_library():
    assert OPERATOR_PROBES
    kinds = {p.kind for p in OPERATOR_PROBES}
    assert {"match-all", "control", "time"} <= kinds
    assert any(p.value == {"$ne": None} for p in OPERATOR_PROBES
               if isinstance(p.value, dict))
    qs = query_style_params("user")
    assert "user[$ne]" in qs and "user[$gt]" in qs
    assert qs["user[$eq]__CONTROL"] == CONTROL_EQ_VALUE
    wp = where_sleep_probe(3)
    assert wp.value == {"$where": "sleep(3000)"}


def test_ssti_unique_math():
    for _ in range(20):
        a, b = random_operands()
        assert 11 <= a <= 98 and 11 <= b <= 98
        probes = ssti_math_probes(a, b)
        assert len(probes) >= 4
        assert all(p.product == a * b for p in probes)
        engines = {p.engine for p in probes}
        assert any("jinja" in e for e in engines)
        assert any("freemarker" in e for e in engines)
    assert CONFIG_PROBES


def test_ssti_evaluated_semantics():
    probe = "{{13*17}}"
    assert ssti_evaluated("the answer is 221 today", probe, 221) is True
    # reflected raw probe => NOT a detection (the classic 49 FP shape)
    assert ssti_evaluated("echo: {{13*17}}", probe, 221) is False
    # product only as substring of a longer number => not a detection
    assert ssti_evaluated("code 2210 here", probe, 221) is False
    assert ssti_evaluated("nothing relevant", probe, 221) is False


def test_cmdi_library():
    mp = cmdi_marker("1", "apibZZ9")
    assert mp and all("apibZZ9" in p.payload for p in mp)
    tps = cmdi_time("1", 3)
    assert any("sleep 3" in p.payload for p in tps)
    assert any("ping -c 3" in p.payload for p in tps)
    seps = {p.technique for p in tps}
    assert len(seps) >= 3


def test_xss_library_and_contexts():
    probes = xss_probes("apibMARK")
    assert len(probes) >= 4
    assert all("apibMARK" in p.payload for p in probes)
    assert classify_reflection_context(
        '{"msg":"hi apibMARK"}', "apibMARK") == "json-string"
    assert classify_reflection_context(
        '<div title="x apibMARK y">', "apibMARK") == "attribute"
    assert classify_reflection_context(
        "<script>var a='apibMARK';</script>", "apibMARK") == "script"
    assert classify_reflection_context(
        "<p>hello apibMARK</p>", "apibMARK") == "html-body"
    assert classify_reflection_context(
        "<p>hello</p>", "apibMARK") == "not-reflected"


def test_xxe_library():
    probes = xxe_payloads("http://127.0.0.1:9/oast/tok/xxe")
    assert len(probes) >= 3
    assert any(p.kind == "oast" for p in probes)
    assert any(p.kind == "file" for p in probes)
    assert FORBIDDEN_TECHNIQUES  # billion laughs documented...
    for p in probes:  # ...and never actually built
        assert "!ENTITY lol" not in p.payload
        assert p.payload.count("<!ENTITY") <= 2


def test_encodings_roundtrip():
    s = "' OR '1'='1-- <x>"
    assert urllib.parse.unquote(ENC.url_encode(s)) == s
    assert urllib.parse.unquote(urllib.parse.unquote(
        ENC.double_url_encode(s))) == s
    assert ENC.url_encode("'") == "%27"
    assert ENC.double_url_encode("'") == "%2527"
    assert ENC.unicode_escape("'") == "\\u0027"
    dec = codecs.decode(ENC.unicode_escape(s).encode("ascii"),
                         "unicode_escape")
    assert dec == s
    by_name = dict(ENC.ENCODINGS)
    assert by_name["plain"](s) == s
    assert ENC.apply_encoding("url", s) == ENC.url_encode(s)


# ----------------------------------------------------------------- stats
def test_stats_basics():
    assert stats.median([3, 1, 2]) == 2
    assert stats.median([1, 2, 3, 4]) == 2.5
    assert stats.median([]) == 0.0
    assert stats.stdev([5]) == 0.0
    assert stats.stdev([1, 1, 1]) == 0.0
    assert stats.stdev([1, 2, 3]) == pytest.approx(1.0)


def test_timing_decision_confirm_and_reject():
    ok = stats.timing_decision([0.10, 0.11, 0.09], [3.05, 3.12], 3)
    assert ok["confirmed"] is True
    assert ok["baseline_median"] == 0.10
    # jitter only: median delay far below 70% of the requested sleep
    jitter = stats.timing_decision([0.10, 0.11, 0.09], [0.30, 0.28], 3)
    assert jitter["confirmed"] is False
    # consistently noisy baseline swallows a modest delay
    noisy = stats.timing_decision([0.5, 2.5, 0.4], [3.1, 3.2], 3)
    assert noisy["confirmed"] is False
    assert stats.timing_decision([0.1], [], 3)["confirmed"] is False


def test_boolean_decision():
    d = stats.boolean_decision("user1 user2",
                               ["user1 user2", "user1 user2"],
                               ["no users", "no users at all here"])
    assert d["confirmed"] is True
    # false page == baseline too => no signal (FP control shape)
    d2 = stats.boolean_decision("same", ["same", "same"], ["same", "same"])
    assert d2["confirmed"] is False
    # true page diverges (wrong context) => no claim
    d3 = stats.boolean_decision("same body here", ["other", "other"],
                                ["no", "no"])
    assert d3["confirmed"] is False


def test_budget_cap():
    b = _Budget(per_family=3)
    key = ("GET /x", "query", "q", "sqli")
    assert [b.take(key) for _ in range(4)] == [True, True, True, False]


def test_iter_targets_coverage():
    ep = Endpoint(method="POST", path="/api/users/123",
                  query_params={"q": "x"},
                  body={"name": "bob", "n": 5},
                  headers={"content-type": "application/json"})
    tgts = _iter_targets(ep)
    assert ("query", "q", "x") in tgts
    assert ("body", "name", "bob") in tgts
    assert ("path", "123", "123") in tgts
    form_ep = Endpoint(method="POST", path="/api/f", body="a=1&b=two")
    ftgts = _iter_targets(form_ep)
    assert ("form", "a", "1") in ftgts and ("form", "b", "two") in ftgts


def test_check_registered():
    assert REGISTRY["injection"] is InjectionCheck
    assert InjectionCheck.name == "injection"


# --------------------------------------------------------- fake clients
class FakeClient:
    """Minimal ScopedHttpClient stand-in: instant responses, .elapsed set
    by the handler — tests never actually sleep for timing techniques."""

    def __init__(self, handler):
        self.handler = handler
        self.request_count = 0
        self.calls = []

    def _dispatch(self, method, url, params=None, json=None, data=None,
                  headers=None):
        self.request_count += 1
        self.calls.append({"method": method, "url": url, "params": params,
                           "json": json, "data": data, "headers": headers})
        return self.handler(method, url, params, json, data)

    def request(self, method, url, role=None, params=None, json=None,
                data=None, headers=None, cookies=None):
        return self._dispatch(method, url, params, json, data, headers)

    def get(self, url, role=None, params=None, headers=None, **kw):
        return self._dispatch("GET", url, params, None, None, headers)

    def post(self, url, role=None, params=None, json=None, data=None,
             headers=None, **kw):
        return self._dispatch("POST", url, params, json, data, headers)

    def put(self, url, role=None, params=None, json=None, data=None,
            headers=None, **kw):
        return self._dispatch("PUT", url, params, json, data, headers)

    def patch(self, url, role=None, params=None, json=None, data=None,
              headers=None, **kw):
        return self._dispatch("PATCH", url, params, json, data, headers)


def _resp(body, status=200, elapsed=0.05, ctype="application/json"):
    return HttpResponse(status=status, headers={"content-type": ctype},
                        body=body, elapsed=elapsed)


def _ctx(client, endpoints, oast=None):
    cfg = ScanConfig(target="http://127.0.0.1:8901",
                     roles={"owner": AuthContext(name="owner")})
    ctx = ScanContext(config=cfg, client=client, endpoints=endpoints)
    ctx.oast = oast
    return ctx


def _payloads_seen(client):
    out = []
    for c in client.calls:
        for src in (c["params"] or {}, c["json"] or {}):
            out += [str(v) for v in src.values()]
        if isinstance(c["data"], dict):
            out += [str(v) for v in c["data"].values()]
        elif isinstance(c["data"], str):
            out.append(c["data"])
        out.append(c["url"])
    return out


# ---- boolean SQLi: vulnerable stub confirms; identical-response stub is silent
def _boolean_handler(method, url, params, json_body, data):
    vals = []
    for src in (params, json_body):
        if isinstance(src, dict):
            vals += [str(v) for v in src.values()]
    text = " ".join(vals) + url
    body = "user1 user2"  # baseline
    if "' AND '1'='2" in text or "' AND '1'='2" in text.replace("%27", "'"):
        body = "no users found"
    return _resp(body)


def test_boolean_sqli_confirmed():
    ep = Endpoint(method="GET", path="/api/users", query_params={"q": "alice"})
    client = FakeClient(_boolean_handler)
    findings = InjectionCheck().run(_ctx(client, [ep]))
    sqli = [f for f in findings if "SQL" in f.title]
    assert len(sqli) == 1
    f = sqli[0]
    assert f.confidence == "confirmed"
    assert f.cwe == "CWE-89"
    assert f.signals  # signals populated...
    assert f.evidence["signals"] == f.signals  # ...and mirrored in evidence
    assert f.signals.get("boolean_technique") == "boolean-blind-repeated"
    assert "boolean-based" in f.title.lower()


def test_always_identical_response_is_silent():
    """FP control: a stub answering the same body to everything must
    produce zero injection findings."""
    ep = Endpoint(method="POST", path="/api/echo",
                  query_params={"q": "x"}, body={"name": "bob"})
    client = FakeClient(lambda m, u, p, j, d: _resp("ok fine"))
    findings = InjectionCheck().run(_ctx(client, [ep]))
    assert findings == []


# ---- SSTI: stub evaluates {{a*b}} server-side
def _ssti_handler(method, url, params, json_body, data):
    vals = []
    for src in (params, json_body):
        if isinstance(src, dict):
            vals += [str(v) for v in src.values()]
    text = " ".join(vals)
    m = re.search(r"(\d+)\*(\d+)", text)
    if m and ("{{" in text or "${" in text or "<%=" in text or "#{" in text):
        return _resp(f"computed result: {int(m.group(1)) * int(m.group(2))}",
                     ctype="text/plain")
    return _resp("rendered template page", ctype="text/plain")


def test_ssti_math_confirmed():
    ep = Endpoint(method="POST", path="/api/render",
                  body={"template": "hello"})
    client = FakeClient(_ssti_handler)
    findings = InjectionCheck().run(_ctx(client, [ep]))
    ssti = [f for f in findings if "template injection" in f.title.lower()]
    assert len(ssti) == 1
    f = ssti[0]
    assert f.confidence == "confirmed"
    a, b = f.signals["operands"]
    assert f.signals["product"] == a * b
    assert f.cwe == "CWE-94"


# ---- timing: .elapsed drives confirm/reject, no real sleeping
def _timing_handler(delay):
    def handler(method, url, params, json_body, data):
        vals = []
        for src in (params, json_body):
            if isinstance(src, dict):
                vals += [str(v) for v in src.values()]
        text = " ".join(vals)
        if "SLEEP(" in text.upper() or "PG_SLEEP(" in text.upper():
            return _resp("rows: 10", elapsed=delay)
        return _resp("rows: 10", elapsed=0.10)
    return handler


def test_time_based_sqli_confirmed_by_elapsed():
    ep = Endpoint(method="GET", path="/api/items", query_params={"id": "1"})
    client = FakeClient(_timing_handler(3.15))
    findings = InjectionCheck().run(_ctx(client, [ep]))
    timed = [f for f in findings if "time-based" in f.title.lower()]
    assert len(timed) == 1
    f = timed[0]
    assert f.confidence in ("likely", "confirmed")
    st = f.signals["time_stats"]
    assert st["sleep_requested"] == 3
    assert st["probe_median"] == pytest.approx(3.15, abs=0.01)
    assert st["baseline_median"] == pytest.approx(0.10, abs=0.01)


def test_time_based_sqli_jitter_rejected():
    ep = Endpoint(method="GET", path="/api/items", query_params={"id": "1"})
    # sleep probes only 0.25s slower than baseline => jitter, not injection
    client = FakeClient(_timing_handler(0.35))
    findings = InjectionCheck().run(_ctx(client, [ep]))
    assert [f for f in findings if "time-based" in f.title.lower()] == []
    assert findings == []


# ---- encoded second pass: wire format carries the named encoding exactly
def test_encoded_query_wire_format():
    ep = Endpoint(method="GET", path="/api/users", query_params={"q": "x"})
    client = FakeClient(lambda m, u, p, j, d: _resp("ok"))
    check = InjectionCheck()
    check._budget = _Budget()
    cfg = ScanConfig(target="http://127.0.0.1:8901",
                     roles={"owner": AuthContext(name="owner")})
    ctx = ScanContext(config=cfg, client=client, endpoints=[ep])
    role = cfg.roles["owner"]
    payload = ENC.double_url_encode("x' AND '1'='1")
    check._send_encoded(ctx, ep, "query", "q", payload, role, "sqli",
                        "double-url")
    urls = [c["url"] for c in client.calls]
    assert urls and "%2527" in urls[0]  # a literal ' survived as %2527


# ---- XXE: file callback / OAST hit / parser error
_XML_EP = Endpoint(method="POST", path="/api/xml/parse", body="<doc/>")


def test_xxe_file_disclosure_confirmed():
    def handler(method, url, params, json_body, data):
        if isinstance(data, str) and "file:///etc/passwd" in data:
            return _resp("root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:")
        return _resp("parsed ok")
    client = FakeClient(handler)
    findings = InjectionCheck().run(_ctx(client, [_XML_EP]))
    xxe = [f for f in findings if "XXE" in f.title or "external entity" in f.title]
    assert len(xxe) == 1
    assert xxe[0].confidence == "confirmed"
    assert xxe[0].cwe == "CWE-611"


def test_xxe_oast_callback_confirmed():
    oast = OASTListener().start()
    try:
        # simulate the target fetching our callback
        oast.hits.append(f"/oast/{oast.token}/xxe")
        client = FakeClient(lambda m, u, p, j, d: _resp("parsed ok"))
        findings = InjectionCheck().run(_ctx(client, [_XML_EP], oast=oast))
        xxe = [f for f in findings if "external entity" in f.title]
        assert len(xxe) == 1
        assert xxe[0].confidence == "confirmed"
        assert xxe[0].signals["technique"] == "xxe-oast-callback"
    finally:
        oast.stop()


def test_xxe_no_callback_no_finding():
    def handler(method, url, params, json_body, data):
        return _resp("parsed ok, nothing fetched")
    client = FakeClient(handler)
    findings = InjectionCheck().run(_ctx(client, [_XML_EP]))
    assert findings == []


def test_xxe_parser_error_is_likely():
    def handler(method, url, params, json_body, data):
        return _resp("SAXParseException: external entity forbidden", status=400)
    client = FakeClient(handler)
    findings = InjectionCheck().run(_ctx(client, [_XML_EP]))
    xxe = [f for f in findings if "XXE" in f.title]
    assert len(xxe) == 1
    assert xxe[0].confidence == "likely"
