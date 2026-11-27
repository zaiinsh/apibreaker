"""Depth tests for the v2 BOLA / BFLA checks + the core/ids.py helpers.

- Pure unit tests for ids.py: kind detection, sequential mutation, base64
  decode->mutate->re-encode roundtrips, hex, URL-encoded, nested path
  segments, header-ID detection, JSON harvesting.
- Integration-style tests with a FakeClient (no network) implementing a tiny
  in-memory vulnerable API: sparse numeric IDs (1007 vs 2091) so that v1's
  naive +1 mutation would MISS the BOLA, encoded (base64) object IDs, and a
  BFLA-vulnerable non-admin-looking path.
"""
import base64
import json
import urllib.parse
from urllib.parse import urlparse

import pytest

from apipentest.core import ids as idlib
from apipentest.core.models import (AuthContext, Endpoint, HttpResponse,
                                    ScanConfig, ScanContext)
from apipentest.checks.base import REGISTRY


# =====================================================================
# ids.py pure unit tests
# =====================================================================

def test_detect_kind_numeric():
    assert idlib.detect_kind("1007") == "numeric"
    assert idlib.detect_kind(1007) == "numeric"


def test_detect_kind_uuid():
    assert idlib.detect_kind("550e8400-e29b-41d4-a716-446655440000") == "uuid"


def test_detect_kind_base64():
    assert idlib.detect_kind("MTAwNw==") == "base64"
    assert idlib.detect_kind("MjA5MQ") == "base64"  # padding optional


def test_detect_kind_hex():
    assert idlib.detect_kind("0003ef") == "hex"
    assert idlib.detect_kind("DEADBEEF1234") == "hex"


def test_detect_kind_urlencoded():
    assert idlib.detect_kind("%31%30%30%37") == "urlencoded"


def test_detect_kind_none():
    assert idlib.detect_kind("hello") is None
    assert idlib.detect_kind("") is None
    assert idlib.detect_kind(True) is None


def test_sequential_mutations():
    assert idlib.sequential_mutations("1007") == ["1008", "1006", "1009", "1005"]
    assert idlib.sequential_mutations("0") == ["1", "2"]  # no negatives
    assert idlib.sequential_mutations("abc") == []


def test_base64_decode_mutate_reencode_roundtrip():
    value = base64.b64encode(b"1007").decode()  # MTAwNw==
    cands = idlib.mutation_candidates(value)
    assert cands, "expected mutation candidates"
    decoded = sorted(base64.b64decode(c).decode() for c in cands)
    assert decoded == ["1006", "1008"]
    # same format: still valid base64 with padding
    for c in cands:
        assert c.endswith("==")
        assert idlib.detect_kind(c) == "base64"


def test_base64_json_inner_mutation():
    inner = json.dumps({"id": 1007})
    value = base64.b64encode(inner.encode()).decode()
    cands = idlib.mutation_candidates(value)
    # mutated payloads differ in length, so the unpadded form needs re-padding
    # for strict decoders; ids._b64_decode_text handles this internally
    def _dec(c):
        return base64.b64decode(c + "==").decode()
    got = sorted(json.loads(_dec(c))["id"] for c in cands)
    assert got == [1006, 1008]


def test_hex_mutation_preserves_width():
    cands = idlib.mutation_candidates("0003ef")  # 0x3ef = 1007
    assert cands, "expected hex candidates"
    assert int(cands[0], 16) == 1008
    assert len(cands[0]) == 6  # width preserved
    assert idlib.detect_kind(cands[0]) == "hex"


def test_urlencoded_mutation_decodes_to_neighbours():
    cands = idlib.mutation_candidates("%31%30%30%37")  # "1007" percent-encoded
    assert sorted(int(c) for c in cands) == [1006, 1008]


def test_coerce_to_format_base64():
    coerced = idlib.coerce_to_format("2091", "MTAwNw==")
    assert coerced is not None
    assert base64.b64decode(coerced).decode() == "2091"


def test_coerce_to_format_plain():
    assert idlib.coerce_to_format("2091", "1007") == "2091"


def test_nested_path_variants():
    variants = idlib.nested_variants("/users/100/orders/500")
    labels = [l for l, _ in variants]
    assert "child_only" in labels and "parent_only" in labels
    assert ("child_only", "/users/100/orders/501") in variants
    assert ("parent_only", "/users/101/orders/500") in variants


def test_nested_parent_swap():
    variants = idlib.nested_variants("/users/100/orders/500",
                                     other_parent_id="999")
    assert ("parent_swap", "/users/999/orders/500") in variants


def test_header_id_detection():
    assert idlib.is_id_header("X-User-Id")
    assert idlib.is_id_header("X-Account-Id")
    assert idlib.is_id_header("X_USER_ID")
    assert not idlib.is_id_header("X-Request-Id")  # correlation, not object
    assert not idlib.is_id_header("X-Trace-Id")
    assert not idlib.is_id_header("Content-Type")


def test_harvest_ids_from_json():
    body = {"orders": [{"id": 1007}, {"id": 2091}],
            "meta": {"total": 2},
            "user": {"user_id": "u-1", "name": "x"}}
    ids = idlib.harvest_ids(body)
    assert "1007" in ids and "2091" in ids and "u-1" in ids
    assert "2" not in ids  # 'total' is not an ID field


def test_parse_path_ids_placeholder():
    pids = idlib.parse_path_ids("/api/users/{id}/orders")
    assert any(p.kind == "placeholder" and p.segment == "{id}" for p in pids)


def test_looks_like_collection():
    assert idlib.looks_like_collection_path("/api/orders")
    assert idlib.looks_like_collection_path("/api/users")
    assert not idlib.looks_like_collection_path("/api/orders/1007")
    assert not idlib.looks_like_collection_path("/api/reports/summary")


# =====================================================================
# Fake vulnerable API (in-memory, no network)
# =====================================================================

class FakeClient:
    """Tiny vulnerable API.

    Orders: 1007 belongs to owner, 2091 to other — SPARSE, so v1's +1
    mutation (1008 -> 404) misses the BOLA; only a cross-role harvested-ID
    swap finds it. Object fetch has NO ownership check (vulnerable).
    Docs: addressed by base64(path-segment) IDs, also no ownership check.
    /api/reports/summary: same data to every role (BFLA-vulnerable, and the
    path does NOT look admin-ish, so v1's path filter would miss it).
    /api/profile: per-role data (safe) — must not be flagged.
    """

    def __init__(self):
        self.orders = {
            1007: {"id": 1007, "item": "laptop", "price": 999,
                   "owner_email": "owner@example.com"},
            2091: {"id": 2091, "item": "phone", "price": 499,
                   "owner_email": "other@example.com"},
        }

    def _resp(self, status, obj=None):
        return HttpResponse(status=status, headers={},
                            body=json.dumps(obj) if obj is not None else "")

    def _route(self, url, role, **kw):
        path = urlparse(url).path
        rname = role.name if role else "anonymous"
        # list endpoint: caller's own orders only (correct behaviour here)
        if path == "/api/orders":
            if rname == "owner":
                return self._resp(200, [self.orders[1007]])
            if rname == "other":
                return self._resp(200, [self.orders[2091]])
            if rname == "admin":
                return self._resp(200, list(self.orders.values()))
            return self._resp(401)
        # object fetch: NO ownership check -> BOLA
        if path.startswith("/api/orders/"):
            try:
                oid = int(path.rsplit("/", 1)[1])
            except ValueError:
                return self._resp(404)
            if oid in self.orders:
                return self._resp(200, self.orders[oid])
            return self._resp(404)
        # base64-encoded object IDs: no ownership check -> BOLA
        if path.startswith("/api/docs/"):
            seg = path.rsplit("/", 1)[1]
            try:
                oid = int(base64.b64decode(seg + "==").decode())
            except Exception:
                return self._resp(404)
            if oid in self.orders:
                return self._resp(200, self.orders[oid])
            return self._resp(404)
        if path == "/api/reports/summary":
            # same privileged function result for every role -> BFLA
            return self._resp(200, {"revenue": 12345, "refunds": 12,
                                   "internal_note": "q3-final"})
        if path == "/api/profile":
            if rname in ("owner", "other", "admin"):
                return self._resp(200, {"user": rname,
                                        "email": f"{rname}@example.com"})
            return self._resp(401)
        return self._resp(404)

    def get(self, url, role=None, **kw):
        return self._route(url, role, **kw)

    def post(self, url, role=None, **kw):
        return self._resp(405)

    def put(self, url, role=None, **kw):
        return self._resp(405)

    def patch(self, url, role=None, **kw):
        return self._resp(405)

    def delete(self, url, role=None, **kw):
        return self._resp(405)


def _roles():
    return {
        "owner": AuthContext(name="owner", own_ids=["1007"],
                             identity={"email": "owner@example.com"}),
        "other": AuthContext(name="other", own_ids=["2091"],
                             identity={"email": "other@example.com"}),
        "admin": AuthContext(name="admin",
                             identity={"email": "admin@example.com"}),
    }


def _ctx(endpoints, roles=None):
    roles = roles or _roles()
    cfg = ScanConfig(target="http://test", roles=roles)
    return ScanContext(config=cfg, client=FakeClient(), endpoints=endpoints)


# =====================================================================
# BOLA depth integration tests
# =====================================================================

def test_registry_names():
    assert REGISTRY["bola"].owasp == "API1:2023"
    assert REGISTRY["bfla"].owasp == "API5:2023"


def test_bola_cross_role_swap_detects_sparse_ids():
    """Sparse IDs 1007/2091: v1's +1 mutation (1008 -> 404) misses; the
    cross-role harvested swap must find the BOLA with ownership proof."""
    ctx = _ctx([
        Endpoint("GET", "/api/orders/1007", source="test"),
        Endpoint("GET", "/api/orders", source="test"),
        Endpoint("GET", "/api/profile", source="test"),
    ])
    findings = REGISTRY["bola"]().run(ctx)
    bola = [f for f in findings
            if f.endpoint == "GET /api/orders/1007"
            and f.confidence == "confirmed"]
    assert bola, f"expected confirmed BOLA, got: {[f.title for f in findings]}"
    f = bola[0]
    assert f.severity == "critical"
    assert f.evidence["strategy"] == "cross_role_swap"
    assert f.evidence["attacked_id"] == "2091"
    assert "2091" in f.evidence.get("foreign_ids", [])
    # no finding on the ID-less safe endpoint
    assert not [f for f in findings if f.endpoint == "GET /api/profile"]


def test_bola_v1_plus_one_would_miss():
    """Sanity: the fake API really does 404 on the +1 neighbour, so this
    test pins WHY the sparse-ID fixture proves depth over v1."""
    c = FakeClient()
    r = c.get("http://test/api/orders/1008",
              role=AuthContext(name="other"))
    assert r.status == 404


def test_bola_encoded_id_cross_role_swap():
    """Base64 object ID in the path: swap must happen in the ID's own
    encoding (MjA5MQ==), with ownership proof."""
    ctx = _ctx([
        Endpoint("GET", "/api/docs/MTAwNw==", source="test"),
    ])
    findings = REGISTRY["bola"]().run(ctx)
    bola = [f for f in findings if f.confidence == "confirmed"]
    assert bola, f"expected confirmed encoded BOLA, got: {[f.title for f in findings]}"
    attacked = [f.evidence["attacked_id"] for f in bola]
    assert any(base64.b64decode(a).decode() == "2091"
               for a in attacked), f"attacked ids: {attacked}"
    assert all(idlib.detect_kind(a) == "base64" for a in attacked)


def test_bola_needs_two_roles():
    ctx = _ctx([Endpoint("GET", "/api/orders/1007", source="test")],
               roles={"owner": AuthContext(name="owner")})
    assert REGISTRY["bola"]().run(ctx) == []


# =====================================================================
# BFLA depth integration tests
# =====================================================================

def test_bfla_wordlist_size():
    from apipentest.checks.bfla import ADMIN_PATHS
    assert len(ADMIN_PATHS) >= 60


def test_bfla_matrix_detects_low_role_on_plain_path():
    """/api/reports/summary does not look admin-ish (v1's path filter would
    skip it); the full role x endpoint matrix must still catch the low-role
    access with a confirmed finding."""
    ctx = _ctx([
        Endpoint("GET", "/api/reports/summary", source="test"),
        Endpoint("GET", "/api/profile", source="test"),
        Endpoint("GET", "/api/orders", source="test"),
    ])
    findings = REGISTRY["bfla"]().run(ctx)
    hit = [f for f in findings
           if f.endpoint == "GET /api/reports/summary"
           and f.confidence == "confirmed"
           and "privileged function" in f.title]
    assert hit, f"expected confirmed BFLA, got: {[(f.title, f.endpoint) for f in findings]}"
    assert hit[0].severity in ("high", "critical")
    # per-role data endpoint must NOT be flagged
    assert not [f for f in findings if f.endpoint == "GET /api/profile"]


def test_bfla_method_switch_rejects_405_quietly():
    """405 on undocumented methods -> no method-switch findings."""
    ctx = _ctx([Endpoint("GET", "/api/profile", source="test")])
    findings = REGISTRY["bfla"]().run(ctx)
    assert not [f for f in findings if "unexpected method" in f.title]


def test_bfla_guessed_paths_only_flag_nontrivial():
    """All guesses 404 on the fake API -> no admin-path findings."""
    ctx = _ctx([Endpoint("GET", "/api/profile", source="test")])
    findings = REGISTRY["bfla"]().run(ctx)
    assert not [f for f in findings if "admin path" in f.title]
