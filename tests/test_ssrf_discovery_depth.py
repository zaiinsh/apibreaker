"""Tests for SSRF + discovery depth build (Group 5).

No real network: everything runs against stub clients returning canned
HttpResponse-like objects, plus the local (127.0.0.1) OAST listener and
redirector servers which the check itself starts.
"""
import pytest
from urllib.parse import urlparse

from apipentest.checks import ssrf as ssrf_mod
from apipentest.checks.ssrf import (
    METADATA_PATHS,
    METADATA_PATTERNS,
    SsrfCheck,
    build_target_variants,
    ip_encodings,
    parser_differential_targets,
)
from apipentest.core.models import (
    AuthContext,
    Endpoint,
    HttpResponse,
    ScanConfig,
    ScanContext,
)
from apipentest.data import wordlists as wl
from apipentest.discovery import crawl as crawl_mod


# ------------------------------------------------------------------ stubs
class StubResp:
    def __init__(self, status=200, body="", headers=None, elapsed=0.05):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.elapsed = elapsed


class StubClient:
    """Generic stub: routes (method, path) -> StubResp via a handler fn."""

    def __init__(self, handler):
        self.handler = handler
        self.request_count = 0
        self.calls = []

    def _run(self, method, url, **kw):
        self.request_count += 1
        self.calls.append((method, url, kw))
        return self.handler(method, url, kw)

    def get(self, url, **kw):
        return self._run("GET", url, **kw)

    def post(self, url, **kw):
        return self._run("POST", url, **kw)

    def put(self, url, **kw):
        return self._run("PUT", url, **kw)

    def patch(self, url, **kw):
        return self._run("PATCH", url, **kw)


def make_ctx(client, endpoints):
    cfg = ScanConfig(
        target="http://127.0.0.1:9999",
        roles={"anonymous": AuthContext(name="anonymous"),
               "owner": AuthContext(name="owner")},
        max_requests=100000,
    )
    return ScanContext(config=cfg, client=client, endpoints=endpoints)


# ------------------------------------------------- 1. IP encoding generators
def test_ip_encodings_127():
    e = ip_encodings("127.0.0.1")
    assert e["decimal"] == "2130706433"
    assert e["octal_full"] == "017700000001"
    assert e["octal_dotted"] == "0177.0.0.1"
    assert e["hex_full"] == "0x7f000001"
    assert e["hex_dotted"] == "0x7f.0.0.1"
    assert e["plain"] == "127.0.0.1"


def test_ip_encodings_metadata():
    e = ip_encodings("169.254.169.254")
    assert e["decimal"] == "2852039166"
    assert e["octal_full"].startswith("0")
    assert e["hex_full"] == "0xa9fea9fe"


def test_build_target_variants_cover_encodings():
    variants = build_target_variants("example.com")
    urls = [u for _, u, _ in variants]
    blob = "\n".join(urls)
    for token in ("2130706433", "017700000001", "0x7f000001", "0177.0.0.1",
                  "127.1", "[::1]", "localhost", "0.0.0.0",
                  "2852039166", "file:///etc/passwd"):
        assert token in blob, f"missing variant {token}"
    # metadata paths present for all three providers
    labels = [l for l, _, _ in variants]
    assert any("metadata-AWS" in l for l in labels)
    assert any("metadata-GCP" in l for l in labels)
    assert any("metadata-Azure" in l for l in labels)
    # GCP hostname form + Azure header note recorded
    azure = [m for _, _, m in variants if m.get("provider") == "Azure"]
    assert any("Metadata: true" in m.get("required_header", "")
               for m in azure)
    gcp_host = [u for _, u, _ in variants if "metadata.google.internal" in u]
    assert gcp_host


def test_parser_differentials_local_only():
    tgts = parser_differential_targets("example.com")
    assert len(tgts) >= 5
    for t in tgts:
        # the second half must always be loopback scope
        assert "127.0.0.1" in t
        assert not any(x in t for x in
                       ("169.254", "10.", "192.168", "8.8.8.8"))


def test_metadata_paths_cover_providers():
    providers = {p for p, _, _ in METADATA_PATHS}
    assert providers == {"AWS", "GCP", "Azure"}
    paths = [p for _, p, _ in METADATA_PATHS]
    assert any("/latest/meta-data/" == p for p in paths)
    assert any("/computeMetadata/v1/" == p for p in paths)
    assert any("metadata/instance" in p for p in paths)


def test_metadata_patterns_match_aws_and_gcp():
    assert METADATA_PATTERNS.search("ami-id: ami-1234")
    assert METADATA_PATTERNS.search("instance-id: i-1234")
    assert METADATA_PATTERNS.search('{"computeMetadata": {}}')


# ------------------------------------------------- 2. wordlist sizes
def test_wordlist_sizes_and_uniqueness():
    assert len(wl.ENDPOINT_WORDLIST) >= 150
    assert len(wl.DOC_CONFIG_PATHS) >= 50
    assert len(wl.GRAPHQL_PATHS) >= 8
    assert len(wl.PARAM_WORDLIST) >= 60
    for name, lst in (("ENDPOINT_WORDLIST", wl.ENDPOINT_WORDLIST),
                      ("DOC_CONFIG_PATHS", wl.DOC_CONFIG_PATHS),
                      ("GRAPHQL_PATHS", wl.GRAPHQL_PATHS),
                      ("PARAM_WORDLIST", wl.PARAM_WORDLIST),
                      ("VERSION_PREFIXES", wl.VERSION_PREFIXES)):
        assert len(lst) == len(set(lst)), f"duplicates in {name}"
    # spot-check grouped coverage
    joined = "\n".join(wl.ENDPOINT_WORDLIST)
    for token in ("api/v2/users", "api/admin/logs", "api/graphql",
                  "api/webhooks", "api/search", "health", "actuator/health",
                  "internal/debug", "api/export"):
        assert token in joined, f"missing {token}"
    joined_p = "\n".join(wl.PARAM_WORDLIST)
    for token in ("id", "user_id", "url", "redirect", "file", "page",
                  "limit", "offset", "sort", "q", "search", "filter",
                  "callback", "token"):
        assert token in joined_p, f"missing param {token}"


# ------------------------------------------------- 3. param discovery
def test_param_discovery_marks_param_when_response_differs():
    baseline = "results: []"
    long_body = "results: [" + "x" * 500 + "]"

    def handler(method, url, kw):
        path = urlparse(url).path
        params = kw.get("params") or {}
        if path == "/api/search":
            if "q" in params:
                return StubResp(200, long_body)
            return StubResp(200, baseline)
        return StubResp(404, "not found")

    client = StubClient(handler)
    ep = Endpoint(method="GET", path="/api/search",
                  source="discovery:wordlist")
    ctx = make_ctx(client, [])
    found = crawl_mod.discover_params_for(ctx, ep, max_probes=200)
    assert "q" in found
    assert ep.query_params["q"] == "test"
    # unrelated params must not be marked
    assert "zzz_nonexistent_param_xyz" not in ep.query_params
    assert "sort" not in found  # stub only differs on q


def test_param_discovery_ignores_unresponsive_endpoint():
    def handler(method, url, kw):
        return StubResp(500, "boom")

    client = StubClient(handler)
    ep = Endpoint(method="GET", path="/api/secret",
                  source="discovery:wordlist")
    ctx = make_ctx(client, [])
    assert crawl_mod.discover_params_for(ctx, ep, max_probes=10) == []


def test_param_discovery_status_change_counts():
    def handler(method, url, kw):
        params = kw.get("params") or {}
        if "verbose" in params:
            return StubResp(401, "auth required")
        return StubResp(200, "ok")

    client = StubClient(handler)
    ep = Endpoint(method="GET", path="/api/users",
                  source="discovery:wordlist")
    ctx = make_ctx(client, [])
    found = crawl_mod.discover_params_for(ctx, ep, max_probes=200)
    assert "verbose" in found


# ------------------------------------------------- 4. JS extraction
def test_extract_endpoints_from_js_template_literals():
    js = """
    const u = `/api/items/${id}`;
    fetch('/api/widgets?page=2');
    axios.get("/api/v1/orders");
    const x = "not-an-endpoint";
    """
    eps = crawl_mod.extract_endpoints_from_js(js, "http://127.0.0.1:9999")
    paths = {e.path for e in eps}
    assert "/api/items/1" in paths
    assert "/api/widgets" in paths
    assert "/api/v1/orders" in paths


def test_discover_js_endpoints_follows_script_srcs():
    html = ('<html><head>'
            '<script src="/static/app.js"></script>'
            '<script src="https://cdn.example.com/lib.js"></script>'
            '</head><body>'
            "fetch('/api/inline')" '</body></html>')
    app_js = "axios.post('/api/upload'); fetch('/api/reports');"

    def handler(method, url, kw):
        path = urlparse(url).path
        if path == "/":
            return StubResp(200, html, {"content-type": "text/html"})
        if path == "/static/app.js":
            return StubResp(200, app_js, {"content-type": "text/javascript"})
        return StubResp(404, "nf")

    client = StubClient(handler)
    ctx = make_ctx(client, [])
    eps = crawl_mod.discover_js_endpoints(ctx)
    paths = {e.path for e in eps}
    assert "/api/upload" in paths
    assert "/api/reports" in paths
    assert "/api/inline" in paths
    # out-of-scope CDN script must NOT be fetched
    fetched = [u for _, u, _ in client.calls]
    assert not any("cdn.example.com" in u for u in fetched)


def test_full_discover_from_base_with_stub(monkeypatch):
    monkeypatch.setattr(crawl_mod, "fetch_spec", lambda *a, **k: None)
    search_body = "hits: []"
    search_q_body = "hits: [" + "y" * 400 + "]"

    def handler(method, url, kw):
        path = urlparse(url).path
        params = kw.get("params") or {}
        if path == "/":
            return StubResp(200, '<script src="/a.js"></script>',
                            {"content-type": "text/html"})
        if path == "/a.js":
            return StubResp(200, "fetch('/api/widgets'); "
                                 "console.log('app loaded'); const v = 1;")
        if path == "/api/search":
            return StubResp(200, search_q_body if "q" in params
                            else search_body)
        if path == "/api/v2/search":
            return StubResp(200, "v2 ok")
        if path == "/api/internal/search":
            return StubResp(200, "internal ok")
        if method == "POST" and path == "/graphql":
            return StubResp(200, '{"data":{"__typename":"Query"}}')
        return StubResp(404, "not found")

    client = StubClient(handler)
    ctx = make_ctx(client, [])
    found = crawl_mod.discover_from_base(ctx)
    by_key = {e.key(): e for e in found}
    assert "GET /api/search" in by_key
    assert "GET /api/widgets" in by_key  # from script src JS
    assert "POST /graphql" in by_key
    # version matrix: /api/internal/search is a sibling of /api/search and
    # is NOT in the wordlist, so it must come from version probing
    assert "GET /api/internal/search" in by_key
    assert "version-variant" in by_key["GET /api/internal/search"].tags
    # param discovery ran on the discovered endpoints
    assert by_key["GET /api/search"].query_params.get("q") == "test"


def test_version_variants_for_versioned_path():
    vs = crawl_mod.version_variants_for("/api/v1/users")
    assert "/api/v2/users" in vs
    assert "/api/v3/users" in vs
    assert "/api/v1/users" not in vs
    vs2 = crawl_mod.version_variants_for("/api/search")
    assert "/api/v2/search" in vs2
    assert "/api/v1/search" in vs2


# ------------------------------------------------- 5. SSRF encoding bypass
def _fetcher_handler_factory():
    """Stub fetcher endpoint: blocks plain internal hosts, 'fetches' only
    the decimal-IP form of 127.0.0.1 (simulating a filter bypass)."""
    def handler(method, url, kw):
        params = kw.get("params") or {}
        body = kw.get("json") or {}
        value = params.get("url") or body.get("url") or ""
        if "/oast/" in value or "/redir/" in value:
            return StubResp(200, "fetched ok")
        try:
            host = urlparse(value).hostname or ""
        except Exception:
            host = ""
        if host == "2130706433":
            return StubResp(200, "INTERNAL-ADMIN-PANEL dashboard root")
        if host in ("127.0.0.1", "localhost", "[::1]") or "169.254" in value:
            return StubResp(403, "blocked by filter")
        if value.startswith("file://"):
            return StubResp(400, "scheme not allowed")
        return StubResp(400, "invalid url")
    return handler


def test_ssrf_decimal_ip_bypass_detected():
    client = StubClient(_fetcher_handler_factory())
    ep = Endpoint(method="GET", path="/fetch",
                  query_params={"url": "http://example.com"},
                  source="discovery:wordlist")
    ctx = make_ctx(client, [ep])
    findings = SsrfCheck().run(ctx)
    targets = [f.evidence.get("target", "") for f in findings]
    assert any("2130706433" in t for t in targets), (
        f"decimal bypass not detected; findings: "
        f"{[(f.title, f.confidence) for f in findings]}")
    f = next(f for f in findings if "2130706433" in f.evidence.get("target", ""))
    assert f.confidence == "likely"
    assert f.owasp == "API7:2023"
    # signals recorded on the finding
    assert f.signals.get("target") == f.evidence["target"]


def test_ssrf_metadata_content_finding():
    def handler(method, url, kw):
        params = kw.get("params") or {}
        value = params.get("url", "")
        if "169.254.169.254" in value and "latest/meta-data" in value:
            return StubResp(200, "ami-id: ami-0abc123\ninstance-id: i-1")
        if "/oast/" in value:
            return StubResp(200, "ok")
        return StubResp(400, "invalid url")

    client = StubClient(handler)
    ep = Endpoint(method="POST", path="/webhook",
                  body={"webhook_url": "http://example.com"},
                  source="manual")
    ctx = make_ctx(client, [ep])
    findings = SsrfCheck().run(ctx)
    md = [f for f in findings if "metadata content" in f.title]
    assert md, [f.title for f in findings]
    assert md[0].evidence["meta"]["provider"] == "AWS"


def test_ssrf_url_value_in_generic_param_is_tested():
    """A URL-looking value in a generically-named param still gets probed."""
    seen_values = []

    def handler(method, url, kw):
        params = kw.get("params") or {}
        seen_values.append(params.get("data", ""))
        return StubResp(400, "invalid url")

    client = StubClient(handler)
    ep = Endpoint(method="GET", path="/ingest",
                  query_params={"data": "http://example.com/feed"},
                  source="discovery:wordlist")
    ctx = make_ctx(client, [ep])
    params = SsrfCheck()._find_url_params(ctx)
    assert any(p[2] == "data" for p in params), params


def test_ssrf_oast_per_param_suffixes_unique():
    """Unique OAST suffixes per param so blind hits don't cross-attribute."""
    hits = []

    def handler(method, url, kw):
        params = kw.get("params") or {}
        body = kw.get("json") or {}
        values = list(params.values()) + (
            [body[k] for k in body] if isinstance(body, dict) else [])
        for v in values:
            if isinstance(v, str) and "/oast/" in v:
                hits.append(v)
        return StubResp(400, "invalid url")

    client = StubClient(handler)
    eps = [
        Endpoint(method="GET", path="/a", query_params={"url": "x"},
                 source="x"),
        Endpoint(method="GET", path="/b", query_params={"redirect": "x"},
                 source="x"),
    ]
    ctx = make_ctx(client, eps)
    findings = SsrfCheck().run(ctx)
    assert len(hits) == 2
    assert hits[0] != hits[1]
    assert "ssrf-0-url" in hits[0] and "ssrf-1-redirect" in hits[1]
    # no blind confirmations fabricate: stub never fetched the callback
    assert not any(f.confidence == "confirmed" for f in findings)


def test_redirector_server_roundtrip():
    srv = ssrf_mod.RedirectorServer().start()
    try:
        rurl, suffix = srv.url_for("http://127.0.0.1/")
        import urllib.error
        import urllib.request

        class NoRedir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedir)
        try:
            with opener.open(rurl, timeout=5) as resp:
                status, location = resp.status, resp.headers["Location"]
        except urllib.error.HTTPError as e:
            status, location = e.code, e.headers["Location"]
        assert status == 302
        assert location == "http://127.0.0.1/"
        assert srv.hit(suffix)
        assert not srv.hit("nope")
    finally:
        srv.stop()


def test_ssrf_no_owner_no_probing():
    client = StubClient(lambda m, u, kw: StubResp(200, "ok"))
    cfg = ScanConfig(target="http://127.0.0.1:9999",
                     roles={"anonymous": AuthContext(name="anonymous")})
    ctx = ScanContext(config=cfg, client=client,
                      endpoints=[Endpoint(method="GET", path="/fetch",
                                          query_params={"url": "x"},
                                          source="x")])
    assert SsrfCheck().run(ctx) == []
