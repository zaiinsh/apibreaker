"""Session engine tests (v2) — no real network.

A fake transport replaces ``requests.Session.request``; handlers are tiny
in-process APIs keyed by (method, path).  Every test asserts observable
behaviour: which requests went out, with which credentials, how often.
"""
from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace

import pytest
import requests
import yaml

from apipentest.core.engine import Engine
from apipentest.core.http import ScopedHttpClient, ScopeViolation
from apipentest.core.models import AuthContext, HttpResponse, ScanConfig, ScanContext
from apipentest.core.session import (
    SessionManager, harvest_identities, json_path_get, jwt_expiry,
    extract_ids_from_profile,
)

TARGET = "http://127.0.0.1:8901"


# --------------------------------------------------------------------------
# fake transport
# --------------------------------------------------------------------------

class Resp:
    def __init__(self, status=200, body=None, headers=None, text=None):
        self.status_code = status
        if text is not None:
            self.text = text
        elif body is not None:
            self.text = json.dumps(body)
        else:
            self.text = ""
        self.headers = headers or {}


class Req:
    def __init__(self, session, method, url, kw):
        from urllib.parse import urlparse
        self.session = session
        self.method = method
        self.url = url
        self.path = urlparse(url).path
        self.headers = kw.get("headers") or {}
        self.cookies = kw.get("cookies") or {}
        self.json = kw.get("json")
        self.data = kw.get("data")
        self.params = kw.get("params")


class FakeApi:
    """Routes (method, path) -> handler(Req) -> Resp; records every call."""

    def __init__(self):
        self.routes = {}
        self.calls = []

    def add(self, method, path, handler):
        self.routes[(method, path)] = handler
        return handler

    def install(self, monkeypatch):
        api = self

        def fake_request(session, method, url, **kw):
            req = Req(session, method.upper(), url, kw)
            api.calls.append(req)
            handler = api.routes.get((req.method, req.path))
            if handler is None:
                return Resp(404, {"error": "not found"})
            return handler(req)

        monkeypatch.setattr(requests.Session, "request", fake_request)
        return self

    def count(self, method, path):
        return sum(1 for c in self.calls if c.method == method and c.path == path)

    def calls_to(self, method, path):
        return [c for c in self.calls if c.method == method and c.path == path]


def make_jwt(exp: float) -> str:
    def b64(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': '7', 'exp': exp})}.sig"


def cfg_with(role: AuthContext, **kw) -> ScanConfig:
    kw.setdefault("requests_per_second", 1000)
    return ScanConfig(target=TARGET, roles={role.name: role}, **kw)


def wired_client(config: ScanConfig):
    client = ScopedHttpClient(config)
    mgr = SessionManager(config, client)
    mgr.attach_client(client)
    return client, mgr


LOGIN_FLOW = {
    "login": {
        "method": "POST", "path": "/api/login",
        "json": {"username": "alice", "password": "pw"},
        "extract": {"type": "json_path", "path": "access_token", "as": "bearer"},
    }
}


def login_role(**flow_over):
    flow = dict(LOGIN_FLOW)
    flow.update(flow_over)
    return AuthContext(name="owner", auth_flow=flow)


# --------------------------------------------------------------------------
# pure helpers
# --------------------------------------------------------------------------

def test_json_path_get():
    data = {"data": {"tokens": [{"access_token": "abc"}]}, "a[0]": None}
    assert json_path_get(data, "data.tokens.0.access_token") == "abc"
    assert json_path_get(data, "data.tokens[0].access_token") == "abc"
    assert json_path_get(data, "data.missing.deep") is None
    assert json_path_get({"access_token": "x"}, "access_token") == "x"
    assert json_path_get(None, "x") is None


def test_jwt_expiry():
    assert jwt_expiry(make_jwt(1893456000)) == 1893456000.0
    assert jwt_expiry("not-a-jwt") is None
    assert jwt_expiry("only.two") is None


def test_extract_ids_from_profile():
    profile = {"id": 42, "user": {"user_id": "42", "uid": 9},
               "tags": [{"sub": "uuid-1"}], "name": "alice", "admin": True}
    ids = extract_ids_from_profile(profile)
    assert ids == ["42", "9", "uuid-1"]


# --------------------------------------------------------------------------
# login flows
# --------------------------------------------------------------------------

def test_login_flow_extracts_token_and_reuses_it(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("POST", "/api/login", lambda r: Resp(200, {"access_token": "tok-123",
                                                       "expires_in": 3600}))
    api.add("GET", "/api/data", lambda r: Resp(200, {"ok": True}))
    role = login_role()
    client, _mgr = wired_client(cfg_with(role))

    resp = client.get(f"{TARGET}/api/data", role=role)
    assert resp.status == 200
    assert api.count("POST", "/api/login") == 1
    sent = api.calls_to("GET", "/api/data")[0]
    assert sent.headers.get("Authorization") == "Bearer tok-123"
    assert role.headers["Authorization"] == "Bearer tok-123"
    # login payload came from the flow config
    assert api.calls_to("POST", "/api/login")[0].json == {"username": "alice",
                                                          "password": "pw"}
    # second request: token still live -> no second login
    client.get(f"{TARGET}/api/data", role=role)
    assert api.count("POST", "/api/login") == 1
    assert api.count("GET", "/api/data") == 2


def test_login_nested_json_path(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("POST", "/api/login",
            lambda r: Resp(200, {"data": {"tokens": [{"access_token": "deep-tok"}]}}))
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = login_role(login={
        "method": "POST", "path": "/api/login", "json": {},
        "extract": {"type": "json_path", "path": "data.tokens.0.access_token",
                    "as": "bearer"}})
    client, _ = wired_client(cfg_with(role))
    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert role.headers["Authorization"] == "Bearer deep-tok"


def test_cookie_login_flow(monkeypatch):
    api = FakeApi().install(monkeypatch)

    def do_login(req):
        req.session.cookies.set("session", "cookie-abc")
        return Resp(200, {"ok": True}, headers={"Set-Cookie": "session=cookie-abc"})

    api.add("POST", "/api/login", do_login)
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = AuthContext(name="owner", auth_flow={"login": {
        "method": "POST", "path": "/api/login", "json": {"u": "a"},
        "extract": {"type": "cookie", "name": "session"}}})
    client, mgr = wired_client(cfg_with(role))

    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert mgr.state_for(role).authenticated is True
    assert role.cookies.get("session") == "cookie-abc"
    data_req = api.calls_to("GET", "/api/data")[0]
    assert data_req.cookies.get("session") == "cookie-abc"


def test_header_extract_login(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("POST", "/api/login",
            lambda r: Resp(200, {}, headers={"x-auth-token": "raw-tok-9"}))
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = AuthContext(name="owner", auth_flow={"login": {
        "method": "POST", "path": "/api/login", "json": {},
        "extract": {"type": "header", "name": "x-auth-token", "as": "raw_header"}}})
    client, _ = wired_client(cfg_with(role))
    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert role.headers["x-auth-token"] == "raw-tok-9"
    assert api.calls_to("GET", "/api/data")[0].headers.get("x-auth-token") == "raw-tok-9"


# --------------------------------------------------------------------------
# OAuth2
# --------------------------------------------------------------------------

def test_oauth_client_credentials(monkeypatch):
    api = FakeApi().install(monkeypatch)
    seen = {}

    def token_ep(req):
        seen.update(req.data or {})
        return Resp(200, {"access_token": "svc-tok", "token_type": "Bearer",
                          "expires_in": 3600})

    api.add("POST", "/oauth/token", token_ep)
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = AuthContext(name="service", auth_flow={"oauth2": {
        "flow": "client_credentials", "token_url": "/oauth/token",
        "client_id": "scanner", "client_secret": "shh", "scope": "api"}})
    client, _ = wired_client(cfg_with(role))
    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert seen["grant_type"] == "client_credentials"
    assert seen["client_id"] == "scanner" and seen["client_secret"] == "shh"
    assert seen["scope"] == "api"
    assert role.headers["Authorization"] == "Bearer svc-tok"


def test_oauth_password_grant(monkeypatch):
    api = FakeApi().install(monkeypatch)
    seen = {}
    api.add("POST", "/oauth/token",
            lambda r: (seen.update(r.data or {}),
                       Resp(200, {"access_token": "pw-tok", "expires_in": 60}))[1])
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = AuthContext(name="owner", auth_flow={"oauth2": {
        "flow": "password", "token_url": "/oauth/token", "client_id": "web",
        "username": "alice", "password": "pw"}})
    client, _ = wired_client(cfg_with(role))
    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert seen["grant_type"] == "password"
    assert seen["username"] == "alice" and seen["password"] == "pw"
    assert role.headers["Authorization"] == "Bearer pw-tok"


def test_oauth_refresh_token_flow_from_cold(monkeypatch):
    api = FakeApi().install(monkeypatch)
    seen = {}
    api.add("POST", "/oauth/token",
            lambda r: (seen.update(r.data or {}),
                       Resp(200, {"access_token": "fresh-1",
                                  "refresh_token": "rt-2", "expires_in": 3600}))[1])
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = AuthContext(name="owner", auth_flow={"oauth2": {
        "flow": "refresh_token", "token_url": "/oauth/token",
        "client_id": "web", "refresh_token": "rt-1"}})
    client, mgr = wired_client(cfg_with(role))
    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert seen["grant_type"] == "refresh_token"
    assert seen["refresh_token"] == "rt-1"
    assert role.headers["Authorization"] == "Bearer fresh-1"
    assert mgr.state_for(role).refresh_token == "rt-2"


def test_oauth_refresh_grant_on_401_then_success(monkeypatch):
    """Mid-scan revocation: stale token -> 401 -> refresh grant -> retry 200."""
    api = FakeApi().install(monkeypatch)
    grants = []

    def token_ep(req):
        grants.append(dict(req.data or {}))
        return Resp(200, {"access_token": "fresh-tok", "refresh_token": "rt-2",
                          "expires_in": 3600})

    def data_ep(req):
        if req.headers.get("Authorization") == "Bearer fresh-tok":
            return Resp(200, {"ok": True})
        return Resp(401, {"error": "expired"})

    api.add("POST", "/oauth/token", token_ep)
    api.add("GET", "/api/data", data_ep)
    role = AuthContext(name="owner",
                       headers={"Authorization": "Bearer stale-tok"},
                       auth_flow={"oauth2": {
                           "flow": "password", "token_url": "/oauth/token",
                           "client_id": "web", "username": "alice",
                           "password": "pw", "refresh_token": "rt-1"}})
    client, mgr = wired_client(cfg_with(role))
    # simulate a token obtained earlier in the scan
    st = mgr._state(role)
    st.authenticated = True
    st.token = "stale-tok"

    resp = client.get(f"{TARGET}/api/data", role=role)
    assert resp.status == 200
    assert len(grants) == 1 and grants[0]["grant_type"] == "refresh_token"
    assert grants[0]["refresh_token"] == "rt-1"
    assert api.count("GET", "/api/data") == 2  # original + one retry
    assert role.headers["Authorization"] == "Bearer fresh-tok"


# --------------------------------------------------------------------------
# 401/403 refresh + retry discipline
# --------------------------------------------------------------------------

def test_401_triggers_login_refresh_and_single_retry(monkeypatch):
    api = FakeApi().install(monkeypatch)
    counter = {"n": 0}

    def do_login(req):
        counter["n"] += 1
        return Resp(200, {"access_token": f"tok-{counter['n']}",
                          "expires_in": 3600})

    def data_ep(req):
        # only the newest token is accepted (server rotated/revoked tok-1)
        if req.headers.get("Authorization") == f"Bearer tok-{counter['n']}" \
                and counter["n"] >= 2:
            return Resp(200, {"ok": True})
        return Resp(401, {})

    api.add("POST", "/api/login", do_login)
    api.add("GET", "/api/data", data_ep)
    role = login_role()
    client, _ = wired_client(cfg_with(role))
    resp = client.get(f"{TARGET}/api/data", role=role)
    assert resp.status == 200
    assert counter["n"] == 2                      # ensure login + one refresh
    assert api.count("GET", "/api/data") == 2     # original + exactly one retry


def test_refresh_cooldown_prevents_loop(monkeypatch):
    api = FakeApi().install(monkeypatch)
    counter = {"n": 0}

    def do_login(req):
        counter["n"] += 1
        return Resp(200, {"access_token": f"tok-{counter['n']}",
                          "expires_in": 3600})

    api.add("POST", "/api/login", do_login)
    api.add("GET", "/api/data", lambda r: Resp(401, {}))  # always rejects
    role = login_role()
    client, mgr = wired_client(cfg_with(role))

    assert client.get(f"{TARGET}/api/data", role=role).status == 401
    assert counter["n"] == 2  # ensure + single refresh, retry failed, no loop
    # immediate second request: refresh is inside the cooldown window
    assert client.get(f"{TARGET}/api/data", role=role).status == 401
    assert counter["n"] == 2
    assert mgr.on_auth_failure(role, HttpResponse(401, {}, "")) is False
    assert mgr.state_for(role).refresh_count == 1


def test_refresh_max_attempts_cap(monkeypatch):
    api = FakeApi().install(monkeypatch)
    counter = {"n": 0}

    def do_login(req):
        counter["n"] += 1
        return Resp(200, {"access_token": f"tok-{counter['n']}",
                          "expires_in": 3600})

    api.add("POST", "/api/login", do_login)
    role = login_role()
    _client, mgr = wired_client(cfg_with(role))
    mgr.refresh_cooldown = 0
    mgr.max_refreshes = 2
    r401 = HttpResponse(401, {}, "")
    assert mgr.on_auth_failure(role, r401) is True
    assert mgr.on_auth_failure(role, r401) is True
    assert mgr.on_auth_failure(role, r401) is False
    assert counter["n"] == 2
    # a non-auth status never triggers a refresh decision
    assert mgr.on_auth_failure(role, HttpResponse(200, {}, "")) is False


def test_expired_token_reauthenticates_on_ensure(monkeypatch):
    api = FakeApi().install(monkeypatch)
    tokens = iter([make_jwt(time.time() - 60), make_jwt(time.time() + 3600)])
    api.add("POST", "/api/login",
            lambda r: Resp(200, {"access_token": next(tokens)}))
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = login_role()
    client, mgr = wired_client(cfg_with(role))
    assert mgr.ensure(role) is True
    assert mgr.is_expired(role) is True  # first JWT was already expired
    resp = client.get(f"{TARGET}/api/data", role=role)
    assert resp.status == 200
    assert api.count("POST", "/api/login") == 2  # ensure re-ran the login
    assert mgr.is_expired(role) is False


def test_refresh_forces_relogin(monkeypatch):
    api = FakeApi().install(monkeypatch)
    counter = {"n": 0}

    def do_login(req):
        counter["n"] += 1
        return Resp(200, {"access_token": f"tok-{counter['n']}",
                          "expires_in": 3600})

    api.add("POST", "/api/login", do_login)
    role = login_role()
    _client, mgr = wired_client(cfg_with(role))
    assert mgr.ensure(role) is True and counter["n"] == 1
    assert mgr.refresh(role) is True and counter["n"] == 2
    assert role.headers["Authorization"] == "Bearer tok-2"


# --------------------------------------------------------------------------
# identity harvesting
# --------------------------------------------------------------------------

def test_identity_harvesting_populates_own_ids(monkeypatch):
    api = FakeApi().install(monkeypatch)
    profile = {"id": 42, "username": "alice", "account_id": "acc-9",
               "profile": {"user_id": 42}}
    api.add("GET", "/api/me", lambda r: Resp(200, profile))
    role = AuthContext(name="owner",
                       headers={"Authorization": "Bearer static"})
    config = cfg_with(role)
    client = ScopedHttpClient(config)
    ctx = ScanContext(config=config, client=client)
    out = harvest_identities(client, config, ctx)
    assert role.own_ids == ["42", "acc-9"]
    assert role.identity["username"] == "alice"
    assert ctx.harvested["ids_by_role"]["owner"] == ["42", "acc-9"]
    assert ctx.harvested["me"]["owner"]["id"] == 42
    assert out["ids_by_role"]["owner"] == ["42", "acc-9"]
    assert "anonymous" not in ctx.harvested["me"]


def test_harvesting_prefers_configured_me_endpoints(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("GET", "/custom/me", lambda r: Resp(200, {"id": "u-1"}))
    role = AuthContext(name="owner", headers={"Authorization": "Bearer s"},
                       auth_flow={"me_endpoints": ["/custom/me"]})
    config = cfg_with(role)
    client = ScopedHttpClient(config)
    ctx = ScanContext(config=config, client=client)
    harvest_identities(client, config, ctx)
    assert api.calls[0].path == "/custom/me"  # configured endpoint tried first
    assert role.own_ids == ["u-1"]


def test_harvesting_failure_never_raises(monkeypatch):
    api = FakeApi().install(monkeypatch)  # every route 404s
    role = AuthContext(name="owner", headers={"Authorization": "Bearer s"})
    config = cfg_with(role)
    client = ScopedHttpClient(config)
    ctx = ScanContext(config=config, client=client)
    out = harvest_identities(client, config, ctx)
    assert out == {"ids_by_role": {}, "me": {}}
    assert role.own_ids == []


# --------------------------------------------------------------------------
# v1 behaviour preserved
# --------------------------------------------------------------------------

def test_v1_role_without_auth_flow_unchanged(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("GET", "/api/data", lambda r: Resp(401, {"error": "nope"}))
    role = AuthContext(name="owner",
                       headers={"Authorization": "Bearer static-tok"})
    config = cfg_with(role)
    client, mgr = wired_client(config)  # manager attached, but no auth_flow
    resp = client.get(f"{TARGET}/api/data", role=role)
    assert resp.status == 401                       # returned as-is
    assert api.count("GET", "/api/data") == 1       # no retry
    assert role.headers["Authorization"] == "Bearer static-tok"
    assert mgr.ensure(role) is True                 # no-op
    assert mgr.refresh(role) is False
    assert mgr.on_auth_failure(role, HttpResponse(401, {}, "")) is False


def test_no_session_manager_behaves_like_v1(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("GET", "/api/data", lambda r: Resp(200, {}))
    role = login_role()
    client = ScopedHttpClient(cfg_with(role))  # never attach a manager
    assert client.session_manager is None
    assert client.get(f"{TARGET}/api/data", role=role).status == 200
    assert api.count("POST", "/api/login") == 0


def test_scope_lock_still_enforced_with_manager(monkeypatch):
    api = FakeApi().install(monkeypatch)
    role = login_role()
    client, _ = wired_client(cfg_with(role))
    with pytest.raises(ScopeViolation):
        client.get("http://evil.example/api/data", role=role)
    # out-of-scope URL never left the machine; the only in-scope call was
    # the lazy login attempt against the configured target itself
    assert all("evil.example" not in c.url for c in api.calls)


def test_delete_gate_still_enforced_with_manager(monkeypatch):
    FakeApi().install(monkeypatch)
    role = login_role()
    client, _ = wired_client(cfg_with(role))
    with pytest.raises(ScopeViolation):
        client.delete(f"{TARGET}/api/data", role=role)


# --------------------------------------------------------------------------
# CLI parsing + engine wiring
# --------------------------------------------------------------------------

def test_cli_load_roles_parses_auth_flow(tmp_path):
    from apipentest.cli import load_roles
    p = tmp_path / "roles.yaml"
    p.write_text(yaml.safe_dump({"roles": {
        "owner": {
            "headers": {"Authorization": "Bearer x"},
            "note": "primary",
            "auth_flow": {
                "login": {"method": "POST", "path": "/api/login",
                          "json": {"username": "alice"},
                          "extract": {"type": "json_path",
                                      "path": "access_token", "as": "bearer"}},
                "me_endpoints": ["/api/me"],
            },
        },
        "plain": {"headers": {"X-Api-Key": "k"}},
    }}))
    roles = load_roles(str(p))
    assert roles["owner"].auth_flow["login"]["path"] == "/api/login"
    assert roles["owner"].auth_flow["me_endpoints"] == ["/api/me"]
    assert roles["owner"].note == "primary"
    assert roles["plain"].auth_flow == {}


def test_cli_build_config_inline_roles_parse_auth_flow():
    from apipentest.cli import build_config
    args = SimpleNamespace(target=None, roles=None, checks=None,
                           max_requests=None, rate=None,
                           allow_destructive=False, min_confidence=None)
    cfg_file = {
        "target": TARGET,
        "roles": {"owner": {"auth_flow": {"oauth2": {
            "flow": "refresh_token", "token_url": "/oauth/token",
            "refresh_token": "rt"}}}},
    }
    config = build_config(args, cfg_file)
    assert config.roles["owner"].auth_flow["oauth2"]["flow"] == "refresh_token"
    assert "anonymous" in config.roles


def test_engine_wires_session_and_summary(monkeypatch):
    api = FakeApi().install(monkeypatch)
    api.add("GET", "/api/me", lambda r: Resp(200, {"id": 7, "username": "alice"}))
    role = AuthContext(name="owner", headers={"Authorization": "Bearer s"})
    config = ScanConfig(target=TARGET, roles={"owner": role},
                        checks=["__no_such_check__"], requests_per_second=1000)
    engine = Engine(config)
    engine.run_checks()
    assert engine.ctx.session is not None
    assert engine.ctx.client.session_manager is engine.ctx.session
    assert role.own_ids == ["7"]
    summary = engine.summary()
    assert summary["identities_harvested"] == 1
    assert summary["identities_by_role"] == {"owner": 1}
