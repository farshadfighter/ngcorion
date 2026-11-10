"""
Findings of the 2.4.1 security review, kept fixed:
* FortiGate VDOM discovery and device options sign in to a device with the credentials given:
  they need the permission that runs audits or hardening (write), not read.
* Software update downloads follow redirects only within git.ngcorion.com.
* A value placed in a CSS string of a report cannot end the string with any line break.
"""
import importlib
import inspect

import pytest

from app.core.dependencies import require_permission
from app.modules.reports.render import _css
from app.modules.software_update import service as S

FA = importlib.import_module("app.modules.fortinet.audit.router")
FH = importlib.import_module("app.modules.fortinet.hardening.router")


def _permission(fn):
    for p in inspect.signature(fn).parameters.values():
        dep = getattr(p.default, "dependency", None)
        if dep is not None and dep.__qualname__.startswith(require_permission.__name__):
            return [c.cell_contents for c in dep.__closure__ if isinstance(c.cell_contents, str)]
    return None


@pytest.mark.parametrize("fn, module", [
    (FA.discover_vdoms, "AUDITING"),
    (FH.discover_fortinet_vdoms, "HARDENING"),
    (FH.get_fortinet_device_options, "HARDENING"),
])
def test_signing_in_to_a_device_needs_write(fn, module):
    assert sorted(_permission(fn)) == sorted([module, "write"])


class _R:
    def __init__(self, status=200, location=None, body=b"ok"):
        self.status_code, self.content = status, body
        self.headers = {"Location": location} if location else {}
        self.is_redirect = bool(location)
        self.closed = False

    def close(self):
        self.closed = True


def test_a_redirect_within_the_release_server_is_followed(monkeypatch):
    seen = []

    def get(url, **kw):
        seen.append((url, kw.get("allow_redirects")))
        if url.endswith("/download/x"):
            return _R(302, "/attachments/abc")
        return _R(200)
    monkeypatch.setattr(S, "_http_get", get)
    r = S._get("https://git.ngcorion.com/download/x")
    assert r.status_code == 200
    assert seen == [("https://git.ngcorion.com/download/x", False), ("https://git.ngcorion.com/attachments/abc", False)]


@pytest.mark.parametrize("location", ["http://169.254.169.254/latest/meta-data/", "https://git.ngcorion.com.evil.example/x",
                                      "//10.0.0.1/x", "http://git.ngcorion.com/x"])
def test_a_redirect_elsewhere_is_refused(monkeypatch, location):
    monkeypatch.setattr(S, "_http_get", lambda url, **kw: _R(302, location))
    with pytest.raises(S.UpdateError):
        S._get("https://git.ngcorion.com/download/x")


def test_endless_redirects_stop(monkeypatch):
    monkeypatch.setattr(S, "_http_get", lambda url, **kw: _R(302, "/again"))
    with pytest.raises(S.UpdateError, match="too many"):
        S._get("https://git.ngcorion.com/download/x")


@pytest.mark.parametrize("brk", ["\n", "\r", "\r\n", "\f"])
def test_a_report_css_value_cannot_end_its_string(brk):
    out = str(_css(f'Acme{brk}"}} body {{ display:none'))
    assert "\n" not in out and "\r" not in out and "\f" not in out
    assert '\\"' in out
