"""Signing in with a credential profile instead of the device's password.

A limited operator must never hold a device password: with a profile they name
it, the server signs in with the stored secret, and they may use only the
profiles granted to them. Everyone else keeps typing credentials.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.asset_groups import profiles as P
from app.modules.asset_groups.profiles import ProfileError, credentials_for


class _Role:
    def __init__(self, value):
        self.value = value


class _User:
    def __init__(self, mode="all", uid=1, role="user"):
        self.asset_scope_mode = mode
        self.id = uid
        self.role = _Role(role)


def _profile(kind="ssh"):
    class _P:
        id = 7
        kind = "ssh"
        username = "audit"
        options = {"port": 22}
        secrets_changed_at = None
    return _P()


def test_a_full_scope_user_keeps_typing_credentials(monkeypatch):
    out = credentials_for(object(), "linux", None, _User(mode="all"),
                          {"ssh_username": "u", "ssh_password": "p"})
    assert out == {"ssh_username": "u", "ssh_password": "p"}


def test_a_limited_user_must_name_a_profile():
    """Without a profile a limited operator would have to be given the device password,
    which defeats the scope: they could then reach it from outside the product."""
    with pytest.raises(ProfileError, match="credential profile"):
        credentials_for(object(), "linux", None, _User(mode="limited"))


def test_a_named_profile_wins_over_typed_credentials(monkeypatch):
    monkeypatch.setattr(P, "params_for", lambda tech, prof, *a, **k: {
        "ssh_username": "audit", "ssh_password": "stored", "profile": "FULL", "job_name": "x"})
    monkeypatch.setattr(P, "mark_used", lambda db, pid: None)
    import app.modules.asset_groups.grants as G
    monkeypatch.setattr(G, "allowed_profile_ids", lambda db, user, pid: True)
    monkeypatch.setattr("app.modules.asset_scope.enforcement.is_limited", lambda u: False)

    class _DB:
        def get(self, model, pk):
            return _profile()

    out = credentials_for(_DB(), "linux", 7, _User(mode="all"),
                          {"ssh_username": "typed", "ssh_password": "typed"})
    assert out["ssh_password"] == "stored"
    # The caller's own options are not overwritten by the profile's.
    assert "profile" not in out and "job_name" not in out


def test_a_limited_user_may_not_use_a_profile_outside_their_grants(monkeypatch):
    import app.modules.asset_groups.grants as G
    monkeypatch.setattr(G, "allowed_profile_ids", lambda db, user, pid: False)

    class _DB:
        def get(self, model, pk):
            return _profile()

    with pytest.raises(ProfileError, match="not in your scope"):
        credentials_for(_DB(), "linux", 7, _User(mode="limited"))


def test_an_unknown_profile_is_refused(monkeypatch):
    """A full-scope user naming a profile that does not exist gets a clear error rather
    than a crash (the grant check is skipped for them)."""
    import app.modules.asset_groups.grants as G
    monkeypatch.setattr(G, "allowed_profile_ids", lambda db, user, pid: True)

    class _DB:
        def get(self, model, pk):
            return None

    with pytest.raises(ProfileError, match="not found"):
        credentials_for(_DB(), "linux", 99, _User(mode="all"))


# ======================================================================
# Who may see which profile
# ======================================================================

def test_a_full_scope_user_sees_every_profile(monkeypatch):
    from app.modules.asset_groups import grants as G
    assert G.visible_profile_ids(object(), _User(mode="all")) is None


def test_a_limited_user_without_grants_sees_every_profile(monkeypatch):
    """No grant means no limit, so an existing limited deployment that never set
    profile grants keeps working exactly as before."""
    from app.modules.asset_groups import grants as G
    monkeypatch.setattr(G, "_granted_ids", lambda db, uid: [])
    assert G.visible_profile_ids(object(), _User(mode="limited")) is None


def test_a_limited_user_with_grants_sees_only_those(monkeypatch):
    from app.modules.asset_groups import grants as G
    monkeypatch.setattr(G, "_granted_ids", lambda db, uid: [3, 5])
    assert G.visible_profile_ids(object(), _User(mode="limited")) == [3, 5]
