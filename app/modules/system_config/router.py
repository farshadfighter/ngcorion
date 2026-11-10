"""
System Configuration API Router

Six sections — time, SNMP, syslog, SMS, SMTP and TLS certificate — applied to
the local host this API runs on.

All routes require JWT authentication. Access is governed by the SYSTEM_CONFIG
module permission, matching the codebase-wide require_permission(module, type)
pattern:
  GET (view) endpoints          -> SYSTEM_CONFIG read
  PUT / POST / DELETE endpoints -> SYSTEM_CONFIG write
Admins bypass permission checks as everywhere else.

Persistence order for the applied sections (time/snmp/syslog) is
save-then-apply: the operator's input is committed first, then pushed to the
host. Since the backend container has no systemd, the apply step is best-effort
— whatever could not be done here comes back as
``{"success": true, "warning": "Config saved. …"}`` with HTTP 200, never a 500
that would hide the fact that the settings were stored. The audit log still
records those as result=failed.
"""
import logging
from typing import Any, Dict, Literal, Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    UploadFile,
)
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.core.database import get_db
from app.core.credential_crypto import PURPOSE_SYSTEM_CONFIG, decrypt, encrypt
from app.core import outbound
from app.core.dependencies import require_admin, require_permission
from app.models import User, log_action
from app.models.system_config import (
    SECTION_LOCALE,
    SECTION_SMS,
    SECTION_SMTP,
    SECTION_SNMP,
    SECTION_SYSLOG,
    SECTION_TIME,
    SystemConfigSetting,
)

from .schemas import (
    ProxyConfig,
    SmsConfig,
    SmsTestRequest,
    SmtpConfig,
    SmtpTestRequest,
    SnmpConfig,
    SyslogConfig,
    TimeConfig,
)
from . import service
from .service import SystemConfigError

logger = logging.getLogger(__name__)

router = APIRouter()

MODULE = "system_config"


# ======================================================================
# Helpers
# ======================================================================

# Fields holding credentials. They are encrypted inside config_json; the rest of
# the payload stays plain JSON. Values without the marker are rows written
# before encryption was introduced and are read as-is until next saved.
_SECRET_FIELDS = ("v2_community", "v3_auth_password", "v3_priv_password", "api_key", "password")
_ENC_PREFIX = "enc:v1:"


def _seal(payload: Dict[str, Any]) -> Dict[str, Any]:
    sealed = dict(payload)
    for field in _SECRET_FIELDS:
        value = sealed.get(field)
        if isinstance(value, str) and value and not value.startswith(_ENC_PREFIX):
            sealed[field] = _ENC_PREFIX + encrypt(value, PURPOSE_SYSTEM_CONFIG)
    return sealed


def _unseal(payload: Dict[str, Any]) -> Dict[str, Any]:
    opened = dict(payload)
    for field in _SECRET_FIELDS:
        value = opened.get(field)
        if isinstance(value, str) and value.startswith(_ENC_PREFIX):
            opened[field] = decrypt(value[len(_ENC_PREFIX):], PURPOSE_SYSTEM_CONFIG)
    return opened


def _load(db: Session, section: str) -> Dict[str, Any]:
    """Stored payload for a section ({} when never configured)."""
    row = (
        db.query(SystemConfigSetting)
        .filter(SystemConfigSetting.section == section)
        .first()
    )
    return _unseal(row.config_json or {}) if row else {}


def _save(
    db: Session, section: str, payload: Dict[str, Any], user: User
) -> SystemConfigSetting:
    """Upsert the single row for this section."""
    row = (
        db.query(SystemConfigSetting)
        .filter(SystemConfigSetting.section == section)
        .first()
    )
    if row is None:
        row = SystemConfigSetting(section=section)
        db.add(row)
    row.config_json = _seal(payload)
    row.updated_by = user.id
    db.commit()
    db.refresh(row)
    return row


def _log(
    db: Session,
    user_id: Optional[int],
    username: Optional[str],
    action: str,
    detail: str,
    result: str = "success",
) -> None:
    log_action(
        db, user_id=user_id, username=username,
        action=action, module=MODULE, detail=detail, result=result,
    )


def _updated_at(db: Session, section: str) -> Optional[str]:
    row = (
        db.query(SystemConfigSetting)
        .filter(SystemConfigSetting.section == section)
        .first()
    )
    return row.updated_at.isoformat() if row and row.updated_at else None


def _persist_and_apply(
    db: Session,
    user: User,
    section: str,
    payload: Dict[str, Any],
    apply_fn,
) -> Optional[str]:
    """Save the section, then apply it to the host (see module docstring).

    Returns None when the host accepted everything, or a single warning string
    describing what still has to be done by hand. A host that can't be
    reconfigured from here is not a request failure: the settings are stored, so
    the caller gets 200 with the warning rather than a 500 that hides the save.
    """
    user_id, username = user.id, user.username
    _save(db, section, payload, user)

    action = f"system_config.{section}.update"
    warnings = apply_fn(payload) or []
    if not warnings:
        _log(db, user_id, username, action,
             detail=f"Applied {section} configuration")
        return None

    warning = "Config saved. " + " ".join(warnings)
    # result=failed keeps the audit trail honest even though the API returns 200.
    _log(db, user_id, username, action,
         detail=f"Saved with warnings: {' '.join(warnings)}", result="failed")
    return warning


# ======================================================================
# 1. Time
# ======================================================================

@router.get("/time")
def get_time_config(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
    db: Session = Depends(get_db),
):
    """Stored time settings plus the host's live clock state."""
    return {
        "config": _load(db, SECTION_TIME) or None,
        "server_time": service.system_time_status(),
        "updated_at": _updated_at(db, SECTION_TIME),
    }


@router.put("/time")
def update_time_config(
    data: TimeConfig,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Save the time settings and apply them with timedatectl/timesyncd."""
    payload = data.model_dump(mode="json")
    warning = _persist_and_apply(db, current_user, SECTION_TIME, payload,
                                 service.apply_time_config)
    return {
        "success": True,
        "warning": warning,
        "config": payload,
        "server_time": service.system_time_status(),
        "updated_at": _updated_at(db, SECTION_TIME),
    }


# ======================================================================
# 2. SNMP
# ======================================================================

@router.get("/snmp")
def get_snmp_config(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
    db: Session = Depends(get_db),
):
    """SNMP settings with the v3 passwords masked."""
    stored = _load(db, SECTION_SNMP)
    return {
        "config": service.mask_snmp(stored) if stored else None,
        "updated_at": _updated_at(db, SECTION_SNMP),
    }


@router.put("/snmp")
def update_snmp_config(
    data: SnmpConfig,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Save the SNMP settings, rewrite snmpd.conf and restart snmpd.

    Passwords echoed back as the mask keep their stored value, so a client that
    re-submits a masked GET never overwrites a real password with asterisks.
    """
    stored = _load(db, SECTION_SNMP)
    payload = data.model_dump(mode="json")
    payload["v2_community"] = service.unmask(
        payload.get("v2_community"), stored.get("v2_community")
    )
    payload["v3_auth_password"] = service.unmask(
        payload.get("v3_auth_password"), stored.get("v3_auth_password")
    )
    payload["v3_priv_password"] = service.unmask(
        payload.get("v3_priv_password"), stored.get("v3_priv_password")
    )
    if payload["version"] == "v3" and not (
        payload.get("v3_auth_password") and payload.get("v3_priv_password")
    ):
        raise HTTPException(
            status_code=400,
            detail="v3_auth_password and v3_priv_password are required for SNMP v3",
        )

    warning = _persist_and_apply(db, current_user, SECTION_SNMP, payload,
                                 service.apply_snmp_config)
    return {
        "success": True,
        "warning": warning,
        "config": service.mask_snmp(payload),
        "updated_at": _updated_at(db, SECTION_SNMP),
    }


# ======================================================================
# 3. Syslog
# ======================================================================

@router.get("/syslog")
def get_syslog_config(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
    db: Session = Depends(get_db),
):
    """The stored syslog forwarding settings."""
    return {
        "config": _load(db, SECTION_SYSLOG) or None,
        "updated_at": _updated_at(db, SECTION_SYSLOG),
    }


@router.put("/syslog")
def update_syslog_config(
    data: SyslogConfig,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Save the syslog settings, write the rsyslog drop-in and restart rsyslog."""
    payload = data.model_dump(mode="json")
    warning = _persist_and_apply(db, current_user, SECTION_SYSLOG, payload,
                                 service.apply_syslog_config)
    return {
        "success": True,
        "warning": warning,
        "config": payload,
        "updated_at": _updated_at(db, SECTION_SYSLOG),
    }


# ======================================================================
# 4. SMS
# ======================================================================

@router.get("/sms")
def get_sms_config(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
    db: Session = Depends(get_db),
):
    """SMS settings with the API key and password masked."""
    stored = _load(db, SECTION_SMS)
    return {
        "config": service.mask_sms(stored) if stored else None,
        "updated_at": _updated_at(db, SECTION_SMS),
    }


@router.put("/sms")
def update_sms_config(
    data: SmsConfig,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Save the SMS settings (no host-level change to apply)."""
    user_id, username = current_user.id, current_user.username
    stored = _load(db, SECTION_SMS)
    payload = data.model_dump(mode="json")
    payload["api_key"] = service.unmask(payload.get("api_key"), stored.get("api_key"))
    payload["password"] = service.unmask(
        payload.get("password"), stored.get("password")
    )
    # Echoing the mask back for a secret that was never stored unmasks to None,
    # which would then be written over a field the schema declares as required
    # (and later fail at send time with an unhelpful error). Reject it here, the
    # way the SNMP route already does for its v3 passwords.
    if not payload.get("api_key"):
        raise HTTPException(
            status_code=400,
            detail="api_key is required; no stored value to keep",
        )

    _save(db, SECTION_SMS, payload, current_user)
    _log(db, user_id, username, "system_config.sms.update",
         detail=f"Updated SMS settings (provider={payload.get('provider')})")
    return {
        "success": True,
        "warning": None,  # nothing to apply on the host
        "config": service.mask_sms(payload),
        "updated_at": _updated_at(db, SECTION_SMS),
    }


@router.post("/sms/test")
def test_sms(
    data: SmsTestRequest,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Send a test SMS with the stored credentials."""
    user_id, username = current_user.id, current_user.username
    stored = _load(db, SECTION_SMS)
    if not stored:
        raise HTTPException(
            status_code=400, detail="SMS is not configured yet"
        )

    result = service.send_test_sms(stored, data.phone)
    _log(db, user_id, username, "system_config.sms.test",
         detail=f"Test SMS to {data.phone}: {result['message']}",
         result="success" if result["success"] else "failed")
    return result


# ======================================================================
# 5. SMTP
# ======================================================================

@router.get("/smtp")
def get_smtp_config(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
    db: Session = Depends(get_db),
):
    """SMTP settings with the password masked."""
    stored = _load(db, SECTION_SMTP)
    return {
        "config": service.mask_smtp(stored) if stored else None,
        "updated_at": _updated_at(db, SECTION_SMTP),
    }


@router.put("/smtp")
def update_smtp_config(
    data: SmtpConfig,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Save the SMTP settings (no host-level change to apply)."""
    user_id, username = current_user.id, current_user.username
    stored = _load(db, SECTION_SMTP)
    payload = data.model_dump(mode="json")
    payload["password"] = service.unmask(
        payload.get("password"), stored.get("password")
    )
    if payload.get("password") is None:
        # See the SMS route: the mask can only stand in for a secret that
        # actually exists. (An empty string is a legitimate SMTP password for a
        # relay that does not authenticate, so only None is rejected.)
        raise HTTPException(
            status_code=400,
            detail="password is required; no stored value to keep",
        )

    _save(db, SECTION_SMTP, payload, current_user)
    _log(db, user_id, username, "system_config.smtp.update",
         detail=f"Updated SMTP settings (host={payload.get('host')}:{payload.get('port')})")
    return {
        "success": True,
        "warning": None,  # nothing to apply on the host
        "config": service.mask_smtp(payload),
        "updated_at": _updated_at(db, SECTION_SMTP),
    }


@router.post("/smtp/test")
def test_smtp(
    data: SmtpTestRequest,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Send a test email with the stored settings."""
    user_id, username = current_user.id, current_user.username
    stored = _load(db, SECTION_SMTP)
    if not stored:
        raise HTTPException(status_code=400, detail="SMTP is not configured yet")

    result = service.send_test_email(stored, str(data.to))
    _log(db, user_id, username, "system_config.smtp.test",
         detail=f"Test email to {data.to}: {result['message']}",
         result="success" if result["success"] else "failed")
    return result


# ======================================================================
# Language (default for users who have not picked one)
# ======================================================================

class LocaleConfig(BaseModel):
    """The default interface language for users who have not chosen one."""
    default_language: Literal["en", "fa"] = "en"


@router.get("/locale")
def get_locale_config(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
    db: Session = Depends(get_db),
):
    """The default interface language."""
    stored = _load(db, SECTION_LOCALE)
    return {"config": stored or {"default_language": "en"}, "updated_at": _updated_at(db, SECTION_LOCALE)}


@router.put("/locale")
def update_locale_config(
    data: LocaleConfig,
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Set the default interface language."""
    user_id, username = current_user.id, current_user.username
    payload = data.model_dump()
    _save(db, SECTION_LOCALE, payload, current_user)
    _log(db, user_id, username, "system_config.locale.update",
         detail=f"Default language set to {payload['default_language']}")
    return {"success": True, "warning": None, "config": payload, "updated_at": _updated_at(db, SECTION_LOCALE)}


# ======================================================================
# 6. Certificate (no DB row — files live in /etc/ngcorion/certs)
# ======================================================================

@router.get("/certificate")
def get_certificate(
    _current_user: User = Depends(require_permission("SYSTEM_CONFIG", "read")),
):
    """Metadata of the installed TLS certificate, read from the file itself."""
    try:
        return service.get_certificate_info()
    except SystemConfigError as exc:
        raise HTTPException(status_code=500, detail=str(exc))


CERT_FILE_MAX = 1024 * 1024


async def _read_small(file: UploadFile) -> bytes:
    """A certificate, key or PFX file: a few kilobytes; anything over 1 MB is not one."""
    data = await file.read(CERT_FILE_MAX + 1)
    if len(data) > CERT_FILE_MAX:
        raise HTTPException(status_code=413, detail="File too large (max 1 MB)")
    return data


@router.post("/certificate/upload")
async def upload_certificate(
    cert_file: Optional[UploadFile] = File(
        None, description="PEM/DER certificate (.cer or .crt)"
    ),
    key_file: Optional[UploadFile] = File(
        None, description="Matching private key (PEM), optional"
    ),
    pfx_file: Optional[UploadFile] = File(
        None, description="PKCS#12 bundle (.pfx) — alternative to cert_file"
    ),
    pfx_password: Optional[str] = Form(None),
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Install a TLS certificate from either a cert(+key) pair or a PFX bundle,
    then hand it to Traefik through the shared ./traefik/certs mount."""
    user_id, username = current_user.id, current_user.username

    if pfx_file is not None and cert_file is not None:
        raise HTTPException(
            status_code=400,
            detail="Upload either cert_file (+ key_file) or pfx_file, not both",
        )
    if pfx_file is None and cert_file is None:
        raise HTTPException(
            status_code=400, detail="cert_file or pfx_file is required"
        )

    try:
        if pfx_file is not None:
            cert_pem, key_pem = service.extract_pfx(
                await _read_small(pfx_file), pfx_password
            )
            source = pfx_file.filename or "bundle.pfx"
        else:
            cert_pem = service.normalize_certificate(await _read_small(cert_file))
            key_pem = (
                service.validate_private_key(await _read_small(key_file))
                if key_file is not None else None
            )
            source = cert_file.filename or "certificate"

        service.save_certificate(cert_pem, key_pem)
        info = service.get_certificate_info()
    except SystemConfigError as exc:
        _log(db, user_id, username, "system_config.certificate.upload",
             detail=f"Upload failed: {exc}", result="failed")
        raise HTTPException(status_code=500, detail=str(exc))

    publish_result = service.publish_certificate_to_proxy()
    _log(db, user_id, username, "system_config.certificate.upload",
         detail=(
             f"Installed certificate from '{source}' "
             f"(issued_to={info.get('issued_to')}, expires_at={info.get('expires_at')}); "
             f"traefik: {publish_result['message']}"
         ),
         result="success" if publish_result["published"] else "failed")

    return {
        "success": True,
        "message": publish_result["message"],
        "certificate": info,
        "traefik": publish_result,
    }


@router.delete("/certificate")
def remove_certificate(
    current_user: User = Depends(require_permission("SYSTEM_CONFIG", "write")),
    db: Session = Depends(get_db),
):
    """Delete the installed certificate and key from disk."""
    user_id, username = current_user.id, current_user.username
    try:
        removed = service.delete_certificate()
    except SystemConfigError as exc:
        _log(db, user_id, username, "system_config.certificate.delete",
             detail=f"Delete failed: {exc}", result="failed")
        raise HTTPException(status_code=500, detail=str(exc))

    if not removed:
        raise HTTPException(status_code=404, detail="No certificate installed")

    _log(db, user_id, username, "system_config.certificate.delete",
         detail="Removed the installed certificate and key")
    # The copy published to traefik/certs is deliberately left in place:
    # removing it would leave Traefik with no certificate at all and break
    # HTTPS for everyone, including this UI.
    return {
        "success": True,
        "message": (
            "Certificate removed. The copy Traefik is serving from "
            "traefik/certs was left in place so HTTPS keeps working; replace it "
            "by uploading a new certificate."
        ),
    }


# ======================================================================
# Outbound proxy (administrators only: it carries the license and update traffic)
# ======================================================================

def _proxy_out(stored: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(stored)
    out["password"] = service.MASK if stored.get("password") else None
    return out


def _proxy_payload(data: ProxyConfig, stored: Dict[str, Any]) -> Dict[str, Any]:
    payload = data.model_dump(mode="json")
    payload["password"] = service.unmask(payload.get("password"), stored.get("password")) or None
    if not payload.get("username"):
        payload["password"] = None
    return payload


def _proxy_summary(payload: Dict[str, Any]) -> str:
    uses = [name for name in outbound.USES if (payload.get("uses") or {}).get(name)]
    auth = ", with a user name" if payload.get("username") else ""
    text = (f"{payload['url']}{auth}; used for {', '.join(uses) or 'nothing'}; "
            f"exceptions: {', '.join(payload.get('no_proxy') or []) or 'none'}")
    return text[:450]


@router.get("/proxy")
def get_proxy_config(
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """The outbound proxy, the password masked; whether the environment (.env) sets one too."""
    import os
    stored = _load(db, outbound.SECTION)
    return {
        "config": _proxy_out(stored) if stored else None,
        "updated_at": _updated_at(db, outbound.SECTION),
        "environment_proxy": bool(os.getenv("HTTPS_PROXY") or os.getenv("https_proxy")),
    }


@router.put("/proxy")
def update_proxy_config(
    data: ProxyConfig,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Save the outbound proxy; every worker follows within a minute (no restart)."""
    user_id, username = current_user.id, current_user.username
    stored = _load(db, outbound.SECTION)
    payload = _proxy_payload(data, stored)
    _save(db, outbound.SECTION, payload, current_user)
    outbound.forget()
    if payload["enabled"]:
        _log(db, user_id, username, "system_config.proxy.update", detail=f"Outbound proxy {_proxy_summary(payload)}")
    else:
        _log(db, user_id, username, "system_config.proxy.update", detail="Outbound proxy off (direct connections)")
    return {"success": True, "warning": None, "config": _proxy_out(payload),
            "updated_at": _updated_at(db, outbound.SECTION)}


@router.post("/proxy/test")
def test_proxy(
    data: ProxyConfig,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Reach the fixed addresses NGCorion uses (NVD, OSV.dev, the license and release servers)
    with the settings in the form, before or after saving them."""
    user_id, username = current_user.id, current_user.username
    payload = _proxy_payload(data, _load(db, outbound.SECTION))
    results = outbound.check(payload if payload["enabled"] else None)
    ok = all(r["ok"] for r in results)
    reached = ", ".join(f"{r['name']} {'ok' if r['ok'] else 'failed'}" for r in results)
    _log(db, user_id, username, "system_config.proxy.test",
         detail=f"Outbound connection test: {reached}", result="success" if ok else "failed")
    return {"success": ok, "results": results,
            "message": "Every address was reached." if ok else "Some addresses could not be reached."}
