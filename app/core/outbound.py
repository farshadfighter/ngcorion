"""
Outbound internet connections of NGCorion and the proxy they go through.

An administrator sets one outbound proxy (System Configuration > Outbound proxy) and chooses
what uses it: the vulnerability and end-of-life feeds (NVD, CISA KEV, EPSS, OSV.dev,
endoflife.date), the license server and the release server of software updates. SMS
gateways, webhooks and mail servers are usually inside the network and always connect
directly.

session(use) gives the requests.Session such a caller uses:

* no proxy set in the interface: requests' usual behaviour, so HTTPS_PROXY / NO_PROXY in the
  environment (.env of a Docker installation) still apply, as before 2.5.0;
* a proxy set and this use ticked: that proxy (with its credentials and exceptions), and the
  environment is ignored;
* a proxy set and this use not ticked: a direct connection.

Only plain (CONNECT) proxies: TLS goes end to end, so certificates are checked as without a
proxy; a proxy that opens TLS (with its own CA) is not supported.

The setting lives in the database (system_config_settings, section "proxy", the password
encrypted) and is read again at most every CACHE_SECONDS, so every worker process follows a
change without a restart.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Dict, Optional
from urllib.parse import quote, urlsplit

import requests

logger = logging.getLogger(__name__)

SECTION = "proxy"
FEEDS = "feeds"
LICENSE = "license"
UPDATES = "updates"
USES = (FEEDS, LICENSE, UPDATES)

CACHE_SECONDS = 30
ENC_PREFIX = "enc:v1:"                         # as app/modules/system_config/router.py seals secrets

_lock = threading.Lock()
_cache: Dict[str, object] = {"at": None, "config": None}      # at None: read on next use


def _read_config() -> Optional[Dict]:
    """The stored proxy setting (password decrypted), or None. Never raises: without a database
    (or before the table exists) there is simply no proxy set here."""
    try:
        from app.core.credential_crypto import PURPOSE_SYSTEM_CONFIG, decrypt
        from app.core.database import SessionLocal
        from app.models.system_config import SystemConfigSetting
        db = SessionLocal()
        try:
            row = db.query(SystemConfigSetting).filter(SystemConfigSetting.section == SECTION).first()
            config = dict(row.config_json or {}) if row else {}
        finally:
            db.close()
        password = config.get("password")
        if isinstance(password, str) and password.startswith(ENC_PREFIX):
            config["password"] = decrypt(password[len(ENC_PREFIX):], PURPOSE_SYSTEM_CONFIG)
    except Exception as exc:                   # noqa: BLE001 - a missing setting must not break a caller
        logger.warning("Outbound proxy setting not readable, connecting without it: %s", exc.__class__.__name__)
        return None
    return config if config.get("enabled") and config.get("url") else None


def config() -> Optional[Dict]:
    """The proxy setting in force (cached for CACHE_SECONDS), or None."""
    with _lock:
        if _cache["at"] is None or time.monotonic() - float(_cache["at"]) > CACHE_SECONDS:
            _cache["config"] = _read_config()
            _cache["at"] = time.monotonic()
        return _cache["config"]  # type: ignore[return-value]


def forget() -> None:
    """Read the setting again on the next use (called after it is saved)."""
    with _lock:
        _cache["at"] = None


def proxy_url(cfg: Dict) -> str:
    """The proxy URL with its credentials, as requests wants it."""
    parts = urlsplit(cfg["url"])
    netloc = parts.hostname or ""
    if ":" in netloc:                          # an IPv6 address
        netloc = f"[{netloc}]"
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    if cfg.get("username"):
        user = quote(cfg["username"], safe="")
        password = quote(cfg.get("password") or "", safe="")
        netloc = f"{user}:{password}@{netloc}"
    return f"{parts.scheme}://{netloc}"


def proxies_for(use: str, cfg: Optional[Dict] = None) -> Optional[Dict[str, str]]:
    """requests' proxies for this use: None when the interface sets no proxy (the environment
    decides), {} for a direct connection, else the proxy and its exceptions."""
    if use not in USES:
        raise ValueError(f"unknown outbound use {use!r}")
    cfg = config() if cfg is None else cfg
    if not cfg:
        return None
    if not (cfg.get("uses") or {}).get(use):
        return {}
    url = proxy_url(cfg)
    out = {"http": url, "https": url}
    if cfg.get("no_proxy"):
        # "*.example.com" as requests understands it: ".example.com" (the domain and below it)
        out["no_proxy"] = ",".join(item[1:] if item.startswith("*.") else item for item in cfg["no_proxy"])
    return out


def _bypass(session: requests.Session, url: str) -> bool:
    no_proxy = (session.proxies or {}).get("no_proxy")
    return bool(no_proxy) and requests.utils.should_bypass_proxies(url, no_proxy=no_proxy)


def _merge_settings(session: requests.Session, original):
    """requests applies no_proxy only to proxies from the environment; the exceptions of the
    proxy set here are applied in the same place, per URL."""
    def merge(url, proxies, stream, verify, cert):
        settings = original(url, proxies, stream, verify, cert)
        if not session.trust_env and _bypass(session, url):
            settings["proxies"] = {}
        return settings
    return merge


def apply(session: requests.Session, use: str, cfg: Optional[Dict] = None) -> requests.Session:
    """Point an existing session (e.g. one with retry adapters) at the proxy for this use; called
    again before each request, it follows a changed setting."""
    proxies = proxies_for(use, cfg)
    if not hasattr(session, "_ngc_merge"):
        session._ngc_merge = True
        session.merge_environment_settings = _merge_settings(session, session.merge_environment_settings)
    if proxies is None:                        # nothing set here: requests' default (environment)
        session.trust_env = True
        session.proxies = {}
    else:
        # The interface decides: the environment's HTTPS_PROXY / NO_PROXY must not override it
        # (requests lets them win over a session's own proxies).
        session.trust_env = False
        session.proxies = proxies
    return session


def session(use: str, cfg: Optional[Dict] = None) -> requests.Session:
    """A new session for this use of the internet."""
    return apply(requests.Session(), use, cfg)


def describe(exc: Exception, through_proxy: bool) -> str:
    """A plain sentence for a failed outbound request."""
    text = str(exc)
    if isinstance(exc, requests.exceptions.ProxyError):
        if "407" in text:
            return "The proxy refused the request: it needs a user name and password, or they are wrong (407)."
        return "The proxy could not be reached or refused the connection."
    if isinstance(exc, requests.exceptions.SSLError):
        if through_proxy:
            return ("The server's certificate could not be verified. A proxy that opens TLS with its "
                    "own certificate is not supported; let it pass this address through.")
        return "The server's certificate could not be verified."
    if isinstance(exc, requests.exceptions.Timeout):
        return "No answer in time."
    if isinstance(exc, requests.exceptions.ConnectionError):
        return ("The connection failed (DNS, firewall or proxy)." if through_proxy
                else "The connection failed (DNS or firewall); a proxy may be needed.")
    return exc.__class__.__name__


# The fixed addresses the connection test asks (never one taken from the request).
def _targets():
    from app.core.license_keys import LICENSE_SERVER_URL
    from app.core.update_keys import RELEASE_SERVER
    from app.modules.advisories.osv import OSV_BASE_URL
    from app.modules.cve.feeds import NVD_API_URL
    return [
        ("NVD", FEEDS, NVD_API_URL + "?resultsPerPage=1", True),
        ("OSV.dev", FEEDS, OSV_BASE_URL + "/ecosystems.txt", True),
        ("lic.ngcorion.com", LICENSE, LICENSE_SERVER_URL.rstrip("/") + "/", False),
        ("git.ngcorion.com", UPDATES, RELEASE_SERVER + "/api/v1/version", False),
    ]


def check(cfg: Optional[Dict], timeout: float = 15.0) -> list:
    """Try each fixed address the way NGCorion would reach it with this setting (cfg None: no
    proxy set here). Any HTTP answer counts as reached. The license and release servers are asked
    without checking their certificate, as NGCorion does (product decision)."""
    import warnings
    from urllib3.exceptions import InsecureRequestWarning
    out = []
    for name, use, url, verify in _targets():
        proxies = proxies_for(use, cfg) if cfg else None
        via = "proxy" if proxies else ("direct" if proxies == {} else "environment")
        s = session(use, cfg) if cfg else requests.Session()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", InsecureRequestWarning)
                resp = s.get(url, timeout=timeout, verify=verify, stream=True, allow_redirects=False)
            resp.close()
            out.append({"name": name, "use": use, "via": via, "ok": True, "status": resp.status_code,
                        "message": f"Reached (HTTP {resp.status_code})."})
        except requests.RequestException as exc:
            out.append({"name": name, "use": use, "via": via, "ok": False, "status": None,
                        "message": describe(exc, via == "proxy")})
        finally:
            s.close()
    return out
