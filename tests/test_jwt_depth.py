"""JWT depth (Group 3): pure jwtkit tests + fake-client integration."""
import json
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from apipentest.core import jwtkit
from apipentest.checks.authn import BrokenAuthCheck, offline_weak_secret
from apipentest.core.models import (AuthContext, Endpoint, HttpResponse,
                                    ScanConfig, ScanContext)

PAYLOAD = {"sub": "42", "user_id": 42, "role": "user", "exp": 9999999999}

# ---------------- pure jwtkit ----------------

def test_build_parse_roundtrip():
    tok = jwtkit.sign_hmac({"typ": "JWT"}, PAYLOAD, b"secret123")
    header, payload, _sig = jwtkit.parse_token(tok)
    assert header["alg"] == "HS256" and payload["sub"] == "42"
    assert jwtkit.verify_hmac(tok, b"secret123")
    assert not jwtkit.verify_hmac(tok, b"wrong")

def test_weak_secret_from_v1_and_extended_lists():
    t1 = jwtkit.sign_hmac({"typ": "JWT"}, PAYLOAD, b"secret123")
    assert offline_weak_secret(t1) == "secret123"
    t2 = jwtkit.sign_hmac({"typ": "JWT"}, PAYLOAD, b"your_jwt_secret")
    assert offline_weak_secret(t2) == "your_jwt_secret"  # extended list only
    secrets = jwtkit.load_weak_secrets()
    assert 300 <= len(secrets) <= 500 and "your_jwt_secret" in secrets

def test_confusion_token_from_sample_jwks():
    # RSA JWK with known modulus bytes -> confusion token is HS256 signed
    # with exactly those bytes (what a confused verifier checks against).
    n_bytes = bytes(range(1, 65))
    jwks = {"keys": [{"kty": "RSA", "kid": "rsa1",
                      "n": jwtkit.b64url_encode(n_bytes),
                      "e": jwtkit.b64url_encode((65537).to_bytes(3, "big"))}]}
    keys = jwtkit.parse_jwks(json.dumps(jwks))
    assert len(keys) == 1
    kb = jwtkit.jwk_key_bytes(keys[0])
    assert kb == n_bytes
    tok = jwtkit.build_confusion_token(PAYLOAD, kb, kid="rsa1")
    header, _p, _s = jwtkit.parse_token(tok)
    assert header["alg"] == "HS256" and header["kid"] == "rsa1"
    assert jwtkit.verify_hmac(tok, n_bytes)

def test_discover_jwks_with_stub_get():
    jwks = json.dumps({"keys": [{"kty": "oct", "k": jwtkit.b64url_encode(b"k" * 32)}]})
    def get(url):
        if url.endswith("/.well-known/openid-configuration"):
            return 200, json.dumps({"jwks_uri": "http://t.example/jwks.json"})
        if url.endswith("://t.example/jwks.json"):
            return 200, jwks
        return 404, ""
    url, keys = jwtkit.discover_jwks(get, "http://t.example")
    assert url == "http://t.example/jwks.json" and keys[0]["kty"] == "oct"

def test_kid_payloads():
    toks = jwtkit.kid_tokens(PAYLOAD, {"alg": "RS256", "typ": "JWT", "kid": "orig"})
    labels = " ".join(l for l, _ in toks)
    assert "dev/null" in labels and "UNION SELECT" in labels
    trav = [t for l, t in toks if "dev/null" in l][0]
    assert jwtkit.verify_hmac(trav, b"")  # traversal -> empty key

def test_embedded_jwk_self_verifies():
    tok = jwtkit.embedded_jwk_token(PAYLOAD)
    header, _p, _s = jwtkit.parse_token(tok)
    assert header["jwk"]["kty"] == "oct"
    embedded_secret = jwtkit.b64url_decode(header["jwk"]["k"])
    assert jwtkit.verify_hmac(tok, embedded_secret)

def test_null_signature_variants():
    toks = jwtkit.null_signature_tokens(PAYLOAD)
    algs = {jwtkit.parse_token(t)[0].get("alg") for _l, t in toks}
    assert {"none", "None", "NONE", "nOnE"} <= algs
    assert all(t.endswith(".") or jwtkit.parse_token(t)[2] for _l, t in toks)

def test_claim_battery_mutates_right_claims():
    muts = dict(jwtkit.claim_mutations(PAYLOAD))
    assert muts["role->admin"]["role"] == "admin"
    assert muts["isAdmin=true"]["isAdmin"] is True
    import time as _t
    assert muts["exp+10y"]["exp"] > int(_t.time()) + 9 * 365 * 24 * 3600
    assert muts["scope->admin"]["scope"] == "admin"
    assert muts["sub-swap"]["sub"] != PAYLOAD["sub"]
    assert "nbf" not in muts["nbf-removed"]

def test_jku_token_points_at_attacker_jwks():
    tok = jwtkit.jku_token(PAYLOAD, "http://127.0.0.1:9999/jwks.json")
    header, _p, _s = jwtkit.parse_token(tok)
    assert header["jku"] == "http://127.0.0.1:9999/jwks.json"
    assert jwtkit.verify_hmac(tok, jwtkit.ATTACKER_SECRET)
    doc = jwtkit.jwks_document(jwtkit.ATTACKER_SECRET)
    assert jwtkit.jwk_key_bytes(doc["keys"][0]) == jwtkit.ATTACKER_SECRET

# ---------------- integration: stub server accepts confusion token ----------------

class _Resp:
    def __init__(self, status, body="{}"):
        self.status, self.body = status, body

class _ConfusedClient:
    """Fake target: real RS256 API (valid token = one exact RS256 token),
    but its verifier ALSO accepts HS256 signed with the RSA modulus bytes
    served from its own JWKS — classic alg confusion."""
    MODULUS = bytes(range(1, 65))
    VALID_RS_TOKEN = jwtkit.build_token(
        {"alg": "RS256", "typ": "JWT", "kid": "rsa1"}, PAYLOAD, "real-rs256-sig")

    def get(self, url, role=None, params=None, **kw):
        if url.endswith("/.well-known/jwks.json"):
            jwks = {"keys": [{"kty": "RSA", "kid": "rsa1",
                              "n": jwtkit.b64url_encode(self.MODULUS),
                              "e": jwtkit.b64url_encode((65537).to_bytes(3, "big"))}]}
            return _Resp(200, json.dumps(jwks))
        auth = (role.headers.get("Authorization") or "") if role else ""
        tok = auth.replace("Bearer ", "")
        if tok == self.VALID_RS_TOKEN or jwtkit.verify_hmac(tok, self.MODULUS):
            return _Resp(200, '{"ok":true}')
        return _Resp(401, "no")

def test_confusion_finding_via_fake_client():
    cfg = ScanConfig(target="http://t.example", checks=["all"])
    cfg.roles = {
        "anonymous": AuthContext("anonymous"),
        "owner": AuthContext("owner", {"Authorization": f"Bearer {_ConfusedClient.VALID_RS_TOKEN}"}),
    }
    ctx = ScanContext(config=cfg, client=_ConfusedClient(),
                      endpoints=[Endpoint("GET", "/api/me", auth_required=True)])
    findings = BrokenAuthCheck().run(ctx)
    titles = [f.title for f in findings]
    assert "JWT RS256->HS256 algorithm confusion accepted" in titles
    conf = [f for f in findings if "confusion" in f.title][0]
    assert conf.confidence == "confirmed" and conf.severity == "critical"
