"""Safety tests: scope lock, destructive gating, license tier (no network)."""
import pytest

from apipentest.core.http import ScopedHttpClient, ScopeViolation
from apipentest.core.license import resolve_tier, gui_allowed
from apipentest.core.models import AuthContext, ScanConfig


def _cfg(**kw):
    roles = {"owner": AuthContext(name="owner",
                                  headers={"Authorization": "Bearer x"})}
    return ScanConfig(target="http://127.0.0.1:8901", roles=roles, **kw)


def test_scope_lock_blocks_other_host():
    client = ScopedHttpClient(_cfg())
    with pytest.raises(ScopeViolation):
        client.request("GET", "http://evil.example/", role=client.config.roles["owner"])


def test_scope_lock_blocks_other_port():
    client = ScopedHttpClient(_cfg())
    with pytest.raises(ScopeViolation):
        client.get("http://127.0.0.1:9999/", role=client.config.roles["owner"])


def test_delete_blocked_by_default():
    client = ScopedHttpClient(_cfg())
    with pytest.raises(ScopeViolation):
        client.delete("http://127.0.0.1:8901/api/users/1",
                      role=client.config.roles["owner"])


def test_delete_allowed_with_flag():
    # in-scope but nothing listening on port 9: passes the destructive gate,
    # then fails at transport level (status 0) instead of ScopeViolation
    roles = {"owner": AuthContext(name="owner")}
    cfg = ScanConfig(target="http://127.0.0.1:9", roles=roles,
                     allow_destructive=True)
    client = ScopedHttpClient(cfg)
    r = client.delete("http://127.0.0.1:9/api/x", role=roles["owner"])
    assert r.status == 0  # transport error, gate was open


def test_license_tiers():
    assert resolve_tier("free") == "free"
    assert resolve_tier("pro") == "pro"
    assert gui_allowed("free") is False
    assert gui_allowed("pro") is True
    assert gui_allowed("weird-value") is False
