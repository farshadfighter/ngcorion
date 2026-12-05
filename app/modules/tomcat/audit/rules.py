"""
Apache Tomcat CIS Benchmark Rules

One rule per control of the benchmark edition the host actually runs.  The
section number, level and Manual/Scored designation come from that edition's
own inventory (``inventories/cis_<version>.py``); the check specification is
shared by key because the same control appears under different numbers in
different editions (4.8 is catalina.policy in Tomcat 7 and catalina.properties
in Tomcat 8).

Everything is decided from configuration the collector reads off the host -
server.xml, context.xml, web.xml, catalina.properties, catalina.policy,
logging.properties, tomcat-users.xml, jaspic-providers.xml, the startup
scripts, the application descriptors and the ownership/mode of each path.
Nothing is inferred from a package version.

Manual controls are never scored: they are reported as skipped with the
evidence that was collected, so a reviewer has the exact file content in front
of them.  "Not Scored" controls in the older documents are still evaluated and
shown but stay out of the percentage, exactly as the document says.
"""

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from .inventories import cis_7, cis_8, cis_9, cis_10, cis_10_1


BENCHMARK_VERSIONS = {
    "7": cis_7.BENCHMARK_LABEL,
    "8": cis_8.BENCHMARK_LABEL,
    "9": cis_9.BENCHMARK_LABEL,
    "10": cis_10.BENCHMARK_LABEL,
    "10.1": cis_10_1.BENCHMARK_LABEL,
}

INVENTORIES = {
    "7": cis_7,
    "8": cis_8,
    "9": cis_9,
    "10": cis_10,
    "10.1": cis_10_1,
}

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class TomcatCISRule:
    """A single CIS control of one Tomcat benchmark edition."""

    id: str                       # "TOMCAT-10.1-4.8"
    cis_section: str              # "4.8" - as the document numbers it
    title: str
    severity: str                 # high/medium/low
    level: str                    # L1/L2
    rationale: str
    remediation: str
    check: Callable[[Dict[str, str], str], bool]
    evidence: Callable[[Dict[str, str], str], str]
    manual: bool = False          # reported, never scored
    scored: bool = True           # False for the old documents' "Not Scored"
    status_label: str = "Automated"  # the document's own word
    gate: str = "10.1"


# ========================= DATA ACCESS =========================

def _text(data: Dict[str, str], key: str) -> str:
    """Collected file content, or "" when the command failed or the file is absent."""
    value = data.get(key, "") or ""
    if value.startswith("<<ERROR:") or value.strip() == "NOT_FOUND":
        return ""
    return value


def _clean(text: str) -> str:
    """Drop XML comments so a commented-out element is not read as active."""
    return re.sub(r"<!--.*?-->", "", text or "", flags=re.S)


def _elements(text: str, tag: str) -> List[Dict[str, str]]:
    """Attributes of every ``<tag ...>`` element outside comments."""
    body = _clean(text)
    found = []
    for match in re.finditer(r"<" + tag + r"\b([^>]*?)/?>", body, re.I | re.S):
        attrs = {}
        for attr in re.finditer(
            r"([\w:.-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", match.group(1)
        ):
            attrs[attr.group(1).lower()] = (
                attr.group(2) if attr.group(2) is not None else attr.group(3)
            )
        found.append(attrs)
    return found


def _blocks(text: str, tag: str) -> List[str]:
    """Inner text of every ``<tag>...</tag>`` element outside comments."""
    return re.findall(
        r"<" + tag + r"\b[^>]*>(.*?)</" + tag + r">", _clean(text), re.I | re.S
    )


def _is_true(value: Optional[str]) -> bool:
    return (value or "").strip().lower() == "true"


def _connectors(data: Dict[str, str]) -> List[Dict[str, str]]:
    return _elements(_text(data, "tomcat_server_xml"), "Connector")


def _ssl_connectors(data: Dict[str, str]) -> List[Dict[str, str]]:
    return [c for c in _connectors(data) if _is_true(c.get("sslenabled"))]


def _apps(data: Dict[str, str]) -> List[Dict[str, str]]:
    """Every deployed application with the descriptors that exist for it.

    The collector prints one ``===APP:<name>===`` block per webapps entry,
    followed by ``===WEBXML===`` / ``===CONTEXTXML===`` / ``===LOGGING===``
    markers and the file content.
    """
    apps: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    field: Optional[str] = None
    for line in _text(data, "tomcat_apps").splitlines():
        marker = re.match(r"^===APP:(.+)===$", line)
        if marker:
            current = {"name": marker.group(1), "web.xml": "", "context.xml": "",
                       "logging.properties": ""}
            apps.append(current)
            field = None
            continue
        if line == "===WEBXML===":
            field = "web.xml"
            continue
        if line == "===CONTEXTXML===":
            field = "context.xml"
            continue
        if line == "===LOGGING===":
            field = "logging.properties"
            continue
        if current is not None and field is not None:
            current[field] += line + "\n"
    return apps


SYSTEM_APPS = ("manager", "host-manager")


def _contexts(data: Dict[str, str]) -> List[Tuple[str, str, str]]:
    """(source, content, application name) for the global context.xml and each app one."""
    out = [("conf/context.xml", _text(data, "tomcat_context_xml"), "")]
    for app in _apps(data):
        if app["context.xml"].strip():
            out.append((f"webapps/{app['name']}/META-INF/context.xml", app["context.xml"],
                        app["name"]))
    return out


def _props(data: Dict[str, str]) -> Dict[str, str]:
    """Parsed catalina.properties, with line continuations joined."""
    raw = re.sub(r"\\\s*\n", "", _text(data, "tomcat_catalina_properties"))
    props = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        props[key.strip()] = value.strip()
    return props


def _logging_props(data: Dict[str, str], key: str = "tomcat_logging_properties") -> Dict[str, str]:
    props = {}
    for line in _text(data, key).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def _env(data: Dict[str, str]) -> Dict[str, str]:
    env = {}
    for line in _text(data, "tomcat_env").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def _stat(data: Dict[str, str], *paths: str) -> Optional[Tuple[str, str, str, str]]:
    """(owner, group, mode, path) for the first of ``paths`` that was stat-ed."""
    lines = _text(data, "tomcat_file_stats").splitlines()
    for wanted in paths:
        for line in lines:
            parts = line.split("|")
            if len(parts) >= 4 and parts[3].strip() == wanted:
                return parts[0], parts[1], parts[2], parts[3].strip()
    return None


def _path(env: Dict[str, str], name: str, *suffix: str) -> str:
    base = env.get(name, "")
    if not base:
        return ""
    return "/".join([base.rstrip("/")] + [s.strip("/") for s in suffix])


def _home(data: Dict[str, str]) -> str:
    return _env(data).get("CATALINA_HOME", "")


def _base(data: Dict[str, str]) -> str:
    env = _env(data)
    return env.get("CATALINA_BASE") or env.get("CATALINA_HOME", "")


def _serverinfo(data: Dict[str, str], prop: str) -> Optional[str]:
    for line in _text(data, "tomcat_serverinfo").splitlines():
        if line.strip().startswith(prop + "="):
            return line.split("=", 1)[1].strip()
    return None


def _truncate(text: str, limit: int = 700) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + " ..."


# ========================= PERMISSION CHECKS =========================

def _owner_ok(owner: str, env: Dict[str, str]) -> bool:
    """Owned by the account Tomcat runs as; a root-owned tree fails even if that
    is the account it happens to run as (the document expects a dedicated one)."""
    service_user = env.get("TOMCAT_USER", "")
    if service_user:
        return owner == service_user and owner != "root"
    return owner not in ("root", "")


def _group_ok(group: str, env: Dict[str, str]) -> bool:
    service_group = env.get("TOMCAT_GROUP", "")
    if service_group:
        return group == service_group
    return bool(group)


def _mode_bits(mode: str) -> Optional[int]:
    try:
        return int(mode, 8)
    except (TypeError, ValueError):
        return None


def _perm_ok(stat: Optional[Tuple[str, str, str, str]], env: Dict[str, str],
             expect: str) -> bool:
    if stat is None:
        return False
    owner, group, mode, _ = stat
    bits = _mode_bits(mode)
    if bits is None or not _owner_ok(owner, env) or not _group_ok(group, env):
        return False
    if expect == "600":
        return bits & 0o777 == 0o600
    if expect == "400":
        return bits & 0o777 == 0o400
    if expect == "no_world":
        return bits & 0o007 == 0
    if expect == "no_world_no_group_write":
        return bits & 0o027 == 0
    return False


def _perm_evidence(stat: Optional[Tuple[str, str, str, str]], path: str,
                   env: Dict[str, str], expect: str) -> str:
    if stat is None:
        return f"{path or '(path not resolved)'}: not found on the host"
    owner, group, mode, actual = stat
    return (
        f"{actual}: owner {owner}:{group}, mode {mode} "
        f"(expected owner {env.get('TOMCAT_USER') or 'a non-root account'}, "
        f"group {env.get('TOMCAT_GROUP') or 'the service group'}, {expect})"
    )


def _perm_rule(path_name: str, expect: str, suffix: Tuple[str, ...] = ()) -> Callable:
    def check(data: Dict[str, str], gate: str) -> bool:
        env = _env(data)
        home, base = _home(data), _base(data)
        candidates = []
        if home:
            candidates.append("/".join([home.rstrip("/")] + list(suffix)))
        if base and base != home:
            candidates.append("/".join([base.rstrip("/")] + list(suffix)))
        if path_name == "home":
            candidates = [home] if home else []
        elif path_name == "base":
            candidates = [base] if base else []
        return _perm_ok(_stat(data, *candidates), env, expect)

    def evidence(data: Dict[str, str], gate: str) -> str:
        env = _env(data)
        home, base = _home(data), _base(data)
        candidates = []
        if path_name == "home":
            candidates = [home] if home else []
        elif path_name == "base":
            candidates = [base] if base else []
        else:
            if home:
                candidates.append("/".join([home.rstrip("/")] + list(suffix)))
            if base and base != home:
                candidates.append("/".join([base.rstrip("/")] + list(suffix)))
        stat = _stat(data, *candidates)
        return _perm_evidence(stat, candidates[0] if candidates else "", env, expect)

    return check, evidence


# ========================= CONFIGURATION HELPERS =========================

def _all_connectors_attr_ok(data: Dict[str, str], attr: str, allowed: Tuple[str, ...],
                            absent_is_ok: bool = True) -> bool:
    connectors = _connectors(data)
    if not connectors:
        return False
    for c in connectors:
        value = c.get(attr)
        if value is None:
            if not absent_is_ok:
                return False
            continue
        if value.strip().lower() not in allowed:
            return False
    return True


def _connector_evidence(data: Dict[str, str], attr: str) -> str:
    connectors = _connectors(data)
    if not connectors:
        return "No Connector element found in server.xml"
    key = attr.lower()
    rows = []
    for i, c in enumerate(connectors, 1):
        rows.append(
            f"Connector #{i}: port={c.get('port', '-')} "
            f"SSLEnabled={c.get('sslenabled', '-')} {attr}={c.get(key, '<absent>')}"
        )
    return "\n".join(rows)


def _listeners(data: Dict[str, str], class_fragment: str) -> List[Dict[str, str]]:
    return [
        listener for listener in _elements(_text(data, "tomcat_server_xml"), "Listener")
        if class_fragment.lower() in (listener.get("classname", "").lower())
    ]


def _startup_scripts(data: Dict[str, str]) -> str:
    return _text(data, "tomcat_catalina_sh") + "\n" + _text(data, "tomcat_setenv_sh")


def _property_set(scripts: str, prop: str, value: str) -> bool:
    return re.search(
        r"-D" + re.escape(prop) + r"=" + re.escape(value) + r"\b", scripts
    ) is not None


# ========================= CHECK SPECIFICATIONS =========================

@dataclass
class _Spec:
    severity: str
    rationale: str
    remediation: str
    check: Callable[[Dict[str, str], str], bool]
    evidence: Callable[[Dict[str, str], str], str]


def _manual_spec(severity: str, rationale: str, remediation: str, evidence: Callable) -> _Spec:
    return _Spec(severity, rationale, remediation, lambda d, g: False, evidence)


EXTRANEOUS_APPS = ("docs", "examples", "ROOT", "manager", "host-manager")


def _extraneous_ok(data: Dict[str, str], gate: str) -> bool:
    deployed = set(_text(data, "tomcat_webapps").split())
    return not (deployed & set(EXTRANEOUS_APPS))


def _server_info_ok(data: Dict[str, str], gate: str) -> bool:
    value = _serverinfo(data, "server.info")
    return bool(value) and not re.match(r"^\s*Apache Tomcat/", value, re.I)


def _server_number_ok(data: Dict[str, str], gate: str) -> bool:
    value = _serverinfo(data, "server.number")
    real = _env(data).get("TOMCAT_VERSION", "")
    version = re.search(r"(\d+(?:\.\d+)+)", real or "")
    if not value:
        return False
    return not version or value.strip() != version.group(1)


def _server_built_ok(data: Dict[str, str], gate: str) -> bool:
    value = _serverinfo(data, "server.built")
    built = _env(data).get("TOMCAT_BUILT", "").strip()
    if not value:
        return False
    return not built or value.strip() != built


def _log_dir_context_ok(data: Dict[str, str], gate: str) -> bool:
    env = _env(data)
    lines = [l for l in _text(data, "tomcat_logging_dirs").splitlines() if l.strip()]
    if not lines:
        return False
    for line in lines:
        parts = line.split("|")
        if len(parts) < 4:
            continue
        bits = _mode_bits(parts[2])
        if bits is None or bits & 0o007 != 0 or not _owner_ok(parts[0], env):
            return False
    return True


def _security_manager_ok(data: Dict[str, str], gate: str) -> bool:
    scripts = _startup_scripts(data)
    return bool(re.search(r"(^|\s)-security(\s|$)", scripts, re.M)) or bool(
        re.search(r"-Djava\.security\.manager", scripts))


def _webapps_evidence(data: Dict[str, str], gate: str) -> str:
    listing = _text(data, "tomcat_webapps").strip()
    return "Deployed web applications:\n" + (listing or "(none listed)")


def _connector_list_evidence(data: Dict[str, str], gate: str) -> str:
    return _connector_evidence(data, "className")


def _serverinfo_evidence(prop: str) -> Callable:
    def evidence(data: Dict[str, str], gate: str) -> str:
        value = _serverinfo(data, prop)
        return f"{prop} = {value if value is not None else '(not found in catalina.jar)'}"
    return evidence


def _error_page_check(data: Dict[str, str], gate: str) -> bool:
    for block in _blocks(_text(data, "tomcat_web_xml"), "error-page"):
        if re.search(r"<exception-type>\s*java\.lang\.Throwable\s*</exception-type>",
                     block, re.I) and re.search(r"<location>\s*\S+\s*</location>", block, re.I):
            return True
    return False


def _error_page_evidence(data: Dict[str, str], gate: str) -> str:
    pages = _blocks(_text(data, "tomcat_web_xml"), "error-page")
    if not pages:
        return "conf/web.xml has no <error-page> element (Tomcat returns its default error page with debug detail)"
    return _truncate("\n".join(" ".join(p.split()) for p in pages))


def _server_attr(data: Dict[str, str], attr: str) -> Optional[str]:
    servers = _elements(_text(data, "tomcat_server_xml"), "Server")
    if not servers:
        return None
    return servers[0].get(attr)


def _shutdown_value_ok(data: Dict[str, str], gate: str) -> bool:
    value = _server_attr(data, "shutdown")
    return value is not None and value.strip().upper() != "SHUTDOWN" and value.strip() != ""


def _shutdown_value_evidence(data: Dict[str, str], gate: str) -> str:
    value = _server_attr(data, "shutdown")
    return f"Server shutdown attribute = {value if value is not None else '<absent>'} (must not be SHUTDOWN)"


def _shutdown_port_ok(data: Dict[str, str], gate: str) -> bool:
    return (_server_attr(data, "port") or "").strip() == "-1"


def _shutdown_port_evidence(data: Dict[str, str], gate: str) -> str:
    value = _server_attr(data, "port")
    return f"Server port attribute = {value if value is not None else '<absent>'} (must be -1 to disable)"


def _realm_classes(data: Dict[str, str]) -> List[str]:
    classes = []
    for source in [_text(data, "tomcat_server_xml")] + [c for _, c, _app in _contexts(data)]:
        for realm in _elements(source, "Realm"):
            classes.append(realm.get("classname", ""))
    return [c for c in classes if c]


def _secure_realms_ok(data: Dict[str, str], gate: str) -> bool:
    insecure = ("MemoryRealm", "JDBCRealm", "UserDatabaseRealm", "JAASRealm")
    return not any(name in c for c in _realm_classes(data) for name in insecure)


def _secure_realms_evidence(data: Dict[str, str], gate: str) -> str:
    classes = _realm_classes(data)
    return "Realm classNames in server.xml/context.xml:\n" + ("\n".join(classes) or "(none)")


def _lockout_ok(data: Dict[str, str], gate: str) -> bool:
    return any("LockOutRealm" in c for c in _realm_classes(data))


def _lockout_evidence(data: Dict[str, str], gate: str) -> str:
    classes = _realm_classes(data)
    return "Realm classNames in server.xml/context.xml:\n" + ("\n".join(classes) or "(none)")


def _client_cert_ok(data: Dict[str, str], gate: str) -> bool:
    ssl = _ssl_connectors(data)
    if not ssl:
        return True  # nothing TLS-terminated here to authenticate against
    host_configs = _elements(_text(data, "tomcat_server_xml"), "SSLHostConfig")
    verification = any(
        (h.get("certificateverification", "").lower() == "required") for h in host_configs
    )
    for connector in ssl:
        if not _is_true(connector.get("clientauth")) and not verification:
            return False
    return True


def _client_cert_evidence(data: Dict[str, str], gate: str) -> str:
    ssl = _ssl_connectors(data)
    if not ssl:
        return "No SSL-enabled Connector: client certificate authentication is not configured"
    rows = [f"Connector port={c.get('port', '-')} clientAuth={c.get('clientauth', '<absent>')}"
            for c in ssl]
    hosts = _elements(_text(data, "tomcat_server_xml"), "SSLHostConfig")
    rows += [f"SSLHostConfig certificateVerification={h.get('certificateverification', '<absent>')}"
             for h in hosts]
    return "\n".join(rows)


def _ssl_enabled_ok(data: Dict[str, str], gate: str) -> bool:
    https = [c for c in _connectors(data) if (c.get("scheme", "http").lower() == "https")]
    return all(_is_true(c.get("sslenabled")) for c in https)


def _scheme_ok(data: Dict[str, str], gate: str) -> bool:
    connectors = _connectors(data)
    if not connectors:
        return False
    for c in connectors:
        scheme = (c.get("scheme") or ("https" if _is_true(c.get("sslenabled")) else "http")).lower()
        if _is_true(c.get("sslenabled")) and scheme != "https":
            return False
        if not _is_true(c.get("sslenabled")) and scheme == "https":
            return False
    return True


def _scheme_evidence(data: Dict[str, str], gate: str) -> str:
    connectors = _connectors(data)
    if not connectors:
        return "No Connector element found in server.xml"
    return "\n".join(
        f"Connector port={c.get('port', '-')} scheme={c.get('scheme', '<default http>')} "
        f"SSLEnabled={c.get('ssl_enabled', 'false')}"
        for c in connectors
    )


def _secure_flag_ok(data: Dict[str, str], gate: str) -> bool:
    for c in _connectors(data):
        secure = c.get("secure")
        if _is_true(c.get("sslenabled")):
            if not _is_true(secure):
                return False
        elif _is_true(secure):
            return False
    return bool(_connectors(data))


def _secure_flag_evidence(data: Dict[str, str], gate: str) -> str:
    connectors = _connectors(data)
    if not connectors:
        return "No Connector element found in server.xml"
    return "\n".join(
        f"Connector port={c.get('port', '-')} SSLEnabled={c.get('ssl_enabled', 'false')} "
        f"secure={c.get('secure', '<absent>')}"
        for c in connectors
    )


def _ssl_protocol_ok(data: Dict[str, str], gate: str) -> bool:
    modern = {"tlsv1.2", "tlsv1.3", "tlsv1.2+tlsv1.3", "tlsv1.3+tlsv1.2"}
    # Tomcat 7/8 documents ask for "TLS" (meaning: no SSLv3); later ones for
    # TLSv1.2/TLSv1.3 only.
    accepted = modern | ({"tls"} if gate in ("7", "8") else set())
    ssl = _ssl_connectors(data)
    if not ssl:
        return True
    host_protocols = [
        h.get("protocols", "") for h in _elements(_text(data, "tomcat_server_xml"), "SSLHostConfig")
        if h.get("protocols")
    ]
    for c in ssl:
        protocol = (c.get("sslprotocol") or "").strip().lower()
        if protocol and protocol not in accepted:
            return False
        if not protocol and host_protocols:
            if not any(_protocol_list_ok(p, accepted) for p in host_protocols):
                return False
    return True


def _protocol_list_ok(value: str, accepted: set) -> bool:
    tokens = [t.strip().lower() for t in re.split(r"[,+]", value) if t.strip()]
    if not tokens:
        return False
    return all(t in accepted or t.startswith("tlsv1.") for t in tokens) and all(
        t in ("tlsv1.2", "tlsv1.3", "tls") for t in tokens
    )


def _ssl_protocol_evidence(data: Dict[str, str], gate: str) -> str:
    ssl = _ssl_connectors(data)
    if not ssl:
        return "No SSL-enabled Connector configured"
    rows = [f"Connector port={c.get('port', '-')} sslProtocol={c.get('sslprotocol', '<absent>')}"
            for c in ssl]
    rows += [f"SSLHostConfig protocols={h.get('protocols', '<absent>')}"
             for h in _elements(_text(data, "tomcat_server_xml"), "SSLHostConfig")]
    return "\n".join(rows)


def _max_post_ok(data: Dict[str, str], gate: str) -> bool:
    connectors = _connectors(data)
    if not connectors:
        return False
    for c in connectors:
        raw = c.get("maxpostsize")
        if raw is None:
            continue  # default 2 MB
        try:
            value = int(raw)
        except ValueError:
            return False
        if value <= 0 or value > 2 * 1024 * 1024:
            return False
    return True


def _max_post_evidence(data: Dict[str, str], gate: str) -> str:
    connectors = _connectors(data)
    if not connectors:
        return "No Connector element found in server.xml"
    return "\n".join(
        f"Connector port={c.get('port', '-')} maxPostSize={c.get('maxpostsize', '<default 2097152>')}"
        for c in connectors
    )


def _app_logging_ok(data: Dict[str, str], gate: str) -> bool:
    apps = [a for a in _apps(data) if a["name"] not in ("manager", "host-manager")]
    if not apps:
        return False
    return all(a["logging.properties"].strip() for a in apps)


def _app_logging_evidence(data: Dict[str, str], gate: str) -> str:
    apps = [a for a in _apps(data) if a["name"] not in ("manager", "host-manager")]
    if not apps:
        return "No application found under webapps"
    return "\n".join(
        f"{a['name']}: {'logging.properties present' if a['logging.properties'].strip() else 'no WEB-INF/classes/logging.properties'}"
        for a in apps
    )


def _handlers_ok(data: Dict[str, str], gate: str) -> bool:
    props = _logging_props(data)
    handlers = props.get("handlers", "")
    return "FileHandler" in handlers or "AsyncFileHandler" in handlers


def _handlers_evidence(data: Dict[str, str], gate: str) -> str:
    return f"handlers = {_logging_props(data).get('handlers', '<absent>')}"


def _access_log_ok(data: Dict[str, str], gate: str) -> bool:
    for _, content, _app in _contexts(data):
        for valve in _elements(content, "Valve"):
            if valve.get("classname", "").endswith("AccessLogValve"):
                return True
    return False


def _access_log_evidence(data: Dict[str, str], gate: str) -> str:
    rows = []
    for source, content, _app in _contexts(data):
        for valve in _elements(content, "Valve"):
            rows.append(f"{source}: className={valve.get('classname', '<absent>')}")
    return "\n".join(rows) or "No Valve element in any context.xml"


def _log_pattern_ok(data: Dict[str, str], gate: str) -> bool:
    required = ("%h", "%t", "%H", "%m", "%U", "%s", "%q", "%r")
    for _, content, _app in _contexts(data):
        for valve in _elements(content, "Valve"):
            if valve.get("classname", "").endswith("AccessLogValve"):
                pattern = valve.get("pattern", "")
                if all(token in pattern for token in required):
                    return True
    return False


def _log_pattern_evidence(data: Dict[str, str], gate: str) -> str:
    rows = []
    for source, content, _app in _contexts(data):
        for valve in _elements(content, "Valve"):
            if valve.get("classname", "").endswith("AccessLogValve"):
                rows.append(f"{source}: pattern={valve.get('pattern', '<absent>')}")
    return "\n".join(rows) or "No AccessLogValve configured in any context.xml"


def _log_dir_context_evidence(data: Dict[str, str], gate: str) -> str:
    rows = []
    for source, content, _app in _contexts(data):
        for valve in _elements(content, "Valve"):
            if valve.get("classname", "").endswith("AccessLogValve"):
                rows.append(f"{source}: directory={valve.get('directory', '<absent>')}")
    return "\n".join(rows) or "No AccessLogValve configured in any context.xml"


def _log_dirs_ok(data: Dict[str, str], gate: str) -> bool:
    env = _env(data)
    lines = [l for l in _text(data, "tomcat_logging_dirs").splitlines() if l.strip()]
    if not lines:
        return False
    for line in lines:
        parts = line.split("|")
        if len(parts) < 4:
            continue
        bits = _mode_bits(parts[2])
        if bits is None or bits & 0o007 != 0 or not _owner_ok(parts[0], env):
            return False
    return True


def _log_dirs_evidence(data: Dict[str, str], gate: str) -> str:
    lines = [l for l in _text(data, "tomcat_logging_dirs").splitlines() if l.strip()]
    return "\n".join(lines) or "No directory= setting found in logging.properties"


def _log_file_size_ok(data: Dict[str, str], gate: str) -> bool:
    props = _logging_props(data)
    limit = None
    for key, value in props.items():
        if key.endswith("FileHandler.limit"):
            try:
                limit = int(value)
            except ValueError:
                return False
    if limit is None or limit <= 0:
        return False
    partition = _partition_bytes(data, _base(data) + "/logs")
    return partition is None or limit <= partition


def _log_file_size_evidence(data: Dict[str, str], gate: str) -> str:
    props = _logging_props(data)
    limits = {k: v for k, v in props.items() if k.endswith("FileHandler.limit")}
    return f"FileHandler.limit settings: {limits or '(none)'}\n" + _truncate(_text(data, "tomcat_df"), 400)


def _partition_bytes(data: Dict[str, str], path: str) -> Optional[int]:
    for line in _text(data, "tomcat_df").splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[-1] == path:
            try:
                return int(parts[1]) * 1024
            except ValueError:
                return None
    return None


def _package_access_ok(data: Dict[str, str], gate: str) -> bool:
    value = _props(data).get("package.access", "")
    required = ("sun.", "org.apache.catalina.", "org.apache.coyote.",
                "org.apache.jasper.", "org.apache.tomcat.")
    listed = [p.strip() for p in value.split(",") if p.strip()]
    return all(any(entry.startswith(req) or req.startswith(entry) for entry in listed)
               for req in required)


def _package_access_evidence(data: Dict[str, str], gate: str) -> str:
    return f"package.access = {_props(data).get('package.access', '<absent>')}"


def _security_manager_evidence(data: Dict[str, str], gate: str) -> str:
    scripts = _startup_scripts(data)
    found = re.findall(r"[^\n]*(?:-security|java\.security\.manager)[^\n]*", scripts)
    return "Startup script lines:\n" + ("\n".join(found) or "(no -security option found)")


def _auto_deploy_ok(data: Dict[str, str], gate: str) -> bool:
    hosts = _elements(_text(data, "tomcat_server_xml"), "Host")
    if not hosts:
        return False
    return all((h.get("autodeploy", "true").lower() == "false") for h in hosts)


def _auto_deploy_evidence(data: Dict[str, str], gate: str) -> str:
    hosts = _elements(_text(data, "tomcat_server_xml"), "Host")
    if not hosts:
        return "No Host element found in server.xml"
    return "\n".join(f"Host name={h.get('name', '-')} autoDeploy={h.get('autodeploy', '<default true>')}"
                     for h in hosts)


def _deploy_on_startup_ok(data: Dict[str, str], gate: str) -> bool:
    hosts = _elements(_text(data, "tomcat_server_xml"), "Host")
    if not hosts:
        return False
    return all((h.get("deployonstartup", "true").lower() == "false") for h in hosts)


def _deploy_on_startup_evidence(data: Dict[str, str], gate: str) -> str:
    hosts = _elements(_text(data, "tomcat_server_xml"), "Host")
    if not hosts:
        return "No Host element found in server.xml"
    return "\n".join(
        f"Host name={h.get('name', '-')} deployOnStartup={h.get('deployonstartup', '<default true>')}"
        for h in hosts
    )


def _separate_partition_evidence(data: Dict[str, str], gate: str) -> str:
    return _truncate(_text(data, "tomcat_df"), 600) or "df returned no output"


def _remote_addr_valve(data: Dict[str, str]) -> List[Tuple[str, Dict[str, str]]]:
    found = []
    sources = [("conf/server.xml", _text(data, "tomcat_server_xml")),
               ("conf/context.xml", _text(data, "tomcat_context_xml"))]
    for app in _apps(data):
        if app["context.xml"].strip():
            sources.append((f"webapps/{app['name']}/META-INF/context.xml", app["context.xml"]))
    sources.append(("manager context", _text(data, "tomcat_manager_context_xml")))
    for source, content in sources:
        for valve in _elements(content, "Valve"):
            if "RemoteAddrValve" in valve.get("classname", ""):
                found.append((source, valve))
    return found


def _admin_app_ok(data: Dict[str, str], gate: str) -> bool:
    return any(valve.get("allow", "").strip() for _, valve in _remote_addr_valve(data))


def _admin_app_evidence(data: Dict[str, str], gate: str) -> str:
    valves = _remote_addr_valve(data)
    if not valves:
        return "No RemoteAddrValve configured in server.xml or any context.xml"
    return "\n".join(f"{source}: allow={v.get('allow', '<absent>')}" for source, v in valves)


def _manager_ssl_ok(data: Dict[str, str], gate: str) -> bool:
    text = _text(data, "tomcat_manager_web_xml")
    return bool(re.search(r"<transport-guarantee>\s*CONFIDENTIAL\s*</transport-guarantee>", text, re.I))


def _manager_ssl_evidence(data: Dict[str, str], gate: str) -> str:
    text = _text(data, "tomcat_manager_web_xml")
    found = re.findall(r"<transport-guarantee>[^<]*</transport-guarantee>", text, re.I)
    return "manager/WEB-INF/web.xml transport-guarantee: " + (", ".join(found) or "(none)")


def _force_ssl_all_ok(data: Dict[str, str], gate: str) -> bool:
    return bool(re.search(r"<transport-guarantee>\s*CONFIDENTIAL\s*</transport-guarantee>",
                          _text(data, "tomcat_web_xml"), re.I))


def _force_ssl_all_evidence(data: Dict[str, str], gate: str) -> str:
    found = re.findall(r"<transport-guarantee>[^<]*</transport-guarantee>",
                       _text(data, "tomcat_web_xml"), re.I)
    return "conf/web.xml transport-guarantee: " + (", ".join(found) or "(none)")


def _manager_renamed_ok(data: Dict[str, str], gate: str) -> bool:
    deployed = set(_text(data, "tomcat_webapps").split())
    return not (deployed & {"manager", "host-manager"})


def _manager_rename_evidence(data: Dict[str, str], gate: str) -> str:
    listing = _text(data, "tomcat_webapps")
    present = [name for name in ("manager", "host-manager") if name in listing.split()]
    return ("Manager applications still deployed: " + ", ".join(present)) if present else (
        "No manager or host-manager application deployed")


def _context_attr_ok(data: Dict[str, str], attr: str, forbidden_true: bool = True,
                     exempt: Tuple[str, ...] = ()) -> bool:
    for _, content, app in _contexts(data):
        if app in exempt:
            continue
        for context in _elements(content, "Context"):
            value = context.get(attr)
            if value is not None and _is_true(value) == forbidden_true:
                return False
        for resources in _elements(content, "Resources"):
            value = resources.get(attr)
            if value is not None and _is_true(value) == forbidden_true:
                return False
    return True


def _context_attr_evidence(data: Dict[str, str], attr: str) -> str:
    rows = []
    for source, content, _app in _contexts(data):
        for tag in ("Context", "Resources"):
            for element in _elements(content, tag):
                if attr in element:
                    rows.append(f"{source}: <{tag} {attr}=\"{element[attr]}\">")
    return "\n".join(rows) or f"No {attr} attribute set in any context.xml (default false)"


def _enable_lookups_ok(data: Dict[str, str], gate: str) -> bool:
    return _all_connectors_attr_ok(data, "enablelookups", ("false",), absent_is_ok=True)


def _connection_timeout_ok(data: Dict[str, str], gate: str) -> bool:
    connectors = _connectors(data)
    if not connectors:
        return False
    for c in connectors:
        raw = c.get("connectiontimeout")
        if raw is None:
            return False  # default 60000 but not explicit; the document asks it be set
        try:
            value = int(raw)
        except ValueError:
            return False
        if value <= 0 or value > 60000:
            return False
    return True


def _connection_timeout_evidence(data: Dict[str, str], gate: str) -> str:
    connectors = _connectors(data)
    if not connectors:
        return "No Connector element found in server.xml"
    return "\n".join(
        f"Connector port={c.get('port', '-')} connectionTimeout={c.get('connectiontimeout', '<absent>')}"
        for c in connectors
    )


def _max_http_header_ok(data: Dict[str, str], gate: str) -> bool:
    connectors = _connectors(data)
    if not connectors:
        return False
    for c in connectors:
        raw = c.get("maxhttpheadersize")
        if raw is None:
            continue  # default 8192
        try:
            value = int(raw)
        except ValueError:
            return False
        if value <= 0 or value > 8192:
            return False
    return True


def _max_http_header_evidence(data: Dict[str, str], gate: str) -> str:
    connectors = _connectors(data)
    if not connectors:
        return "No Connector element found in server.xml"
    return "\n".join(
        f"Connector port={c.get('port', '-')} maxHttpHeaderSize={c.get('maxhttpheadersize', '<default 8192>')}"
        for c in connectors
    )


def _memory_leak_ok(data: Dict[str, str], gate: str) -> bool:
    return bool(_listeners(data, "JreMemoryLeakPreventionListener"))


def _memory_leak_evidence(data: Dict[str, str], gate: str) -> str:
    listeners = _elements(_text(data, "tomcat_server_xml"), "Listener")
    rows = [l.get("classname", "<absent>") for l in listeners]
    return "Listener classNames:\n" + ("\n".join(rows) or "(none)")


def _security_lifecycle_ok(data: Dict[str, str], gate: str) -> bool:
    for listener in _listeners(data, "SecurityLifecycleListener"):
        if listener.get("checkedosusers", "").strip() and listener.get("minimumumask", "").strip():
            return True
    return False


def _security_lifecycle_evidence(data: Dict[str, str], gate: str) -> str:
    found = _listeners(data, "SecurityLifecycleListener")
    if not found:
        return "No SecurityLifecycleListener in server.xml"
    return "\n".join(
        f"checkedOsUsers={l.get('checkedosusers', '<absent>')} "
        f"minimumUmask={l.get('minimumumask', '<absent>')}"
        for l in found
    )


def _log_effective_webxml_ok(data: Dict[str, str], gate: str) -> bool:
    apps = _apps(data)
    if not apps:
        return False
    for app in apps:
        if app["context.xml"].strip():
            contexts = _elements(app["context.xml"], "Context")
            if not contexts or not all(_is_true(c.get("logeffectivewebxml")) for c in contexts):
                return False
        if app["web.xml"].strip():
            roots = _elements(app["web.xml"], "web-app")
            if not roots or not all(_is_true(r.get("metadata-complete")) for r in roots):
                return False
    return True


def _log_effective_webxml_evidence(data: Dict[str, str], gate: str) -> str:
    rows = []
    for app in _apps(data):
        context = (_elements(app["context.xml"], "Context") or [{}])[0]
        root = (_elements(app["web.xml"], "web-app") or [{}])[0]
        rows.append(
            f"{app['name']}: logEffectiveWebXml={context.get('logeffectivewebxml', '<absent>')} "
            f"metadata-complete={root.get('metadata-complete', '<absent>')}"
        )
    return "\n".join(rows) or "No application found under webapps"


def _manager_password_evidence(data: Dict[str, str], gate: str) -> str:
    text = _text(data, "tomcat_manager_web_xml")
    method = re.search(r"<auth-method>\s*([^<]+)\s*</auth-method>", text, re.I)
    realms = re.findall(r"<Realm[^>]*>", text, re.I)
    return (f"manager auth-method: {method.group(1).strip() if method else '<absent>'}\n"
            f"manager Realms: {', '.join(realms) or '(none)'}")


def _limit_methods_ok(data: Dict[str, str], gate: str) -> bool:
    text = _text(data, "tomcat_web_xml")
    for block in re.findall(r"<init-param>(.*?)</init-param>", _clean(text), re.I | re.S):
        if re.search(r"<param-name>\s*readonly\s*</param-name>", block, re.I):
            value = re.search(r"<param-value>\s*([^<]*)\s*</param-value>", block, re.I)
            return value is None or value.group(1).strip().lower() == "true"
    return True  # absent means the default (true)


def _limit_methods_evidence(data: Dict[str, str], gate: str) -> str:
    text = _clean(_text(data, "tomcat_web_xml"))
    blocks = re.findall(r"<init-param>(.*?)</init-param>", text, re.I | re.S)
    readonly = [b for b in blocks if re.search(r"<param-name>\s*readonly\s*</param-name>", b, re.I)]
    return "DefaultServlet readonly init-param: " + (
        " ".join(" ".join(b.split()) for b in readonly) or "(absent - default true)")


def _df_evidence(data: Dict[str, str], gate: str) -> str:
    return _truncate(_text(data, "tomcat_df"), 600) or "df returned no output"


def _catalina_sh_evidence(prop: str, value: str) -> Callable:
    def evidence(data: Dict[str, str], gate: str) -> str:
        scripts = _startup_scripts(data)
        found = re.findall(r"[^\n]*" + re.escape(prop) + r"[^\n]*", scripts)
        return (f"Looking for -D{prop}={value}\n"
                + ("\n".join(found) or "(not found in catalina.sh/setenv.sh)"))
    return evidence


def _manager_access_evidence(data: Dict[str, str], gate: str) -> str:
    valves = _remote_addr_valve(data)
    if not valves:
        return "No RemoteAddrValve in manager.xml/context.xml"
    return "\n".join(f"{source}: allow={v.get('allow', '<absent>')}" for source, v in valves)


SPECS: Dict[str, _Spec] = {
    # ---- Section 1
    "extraneous": _Spec(
        "low",
        "Sample applications and documentation shipped with Tomcat widen the attack surface.",
        "Remove webapps/docs, webapps/examples, webapps/ROOT and - if unused - "
        "webapps/manager and webapps/host-manager.",
        _extraneous_ok,
        _webapps_evidence,
    ),
    "unused_connectors": _manual_spec(
        "medium",
        "Every Connector is a listening service; an unused one is unnecessary exposure.",
        "MANUAL: remove or comment out each Connector in conf/server.xml that the site does not use.",
        _connector_list_evidence,
    ),
    # ---- Section 2
    "server_info": _Spec(
        "low",
        "server.info tells a client the exact server platform.",
        "Edit server.info in org/apache/catalina/util/ServerInfo.properties inside catalina.jar.",
        _server_info_ok,
        _serverinfo_evidence("server.info"),
    ),
    "server_number": _Spec(
        "low",
        "server.number tells a client the exact server version.",
        "Edit server.number in ServerInfo.properties inside catalina.jar.",
        _server_number_ok,
        _serverinfo_evidence("server.number"),
    ),
    "server_built": _Spec(
        "low",
        "server.built tells a client the build date of the server.",
        "Edit server.built in ServerInfo.properties inside catalina.jar.",
        _server_built_ok,
        _serverinfo_evidence("server.built"),
    ),
    "xpoweredby": _Spec(
        "medium",
        "The X-Powered-By header advertises the servlet container to every client.",
        "Set xpoweredBy=\"false\" on every Connector (or remove the attribute), then restart Tomcat.",
        lambda d, g: _all_connectors_attr_ok(d, "xpoweredby", ("false",), absent_is_ok=True),
        lambda d, g: _connector_evidence(d, "xpoweredBy"),
    ),
    "stack_traces": _Spec(
        "high",
        "A stack trace shown to the client discloses class names, libraries and code paths.",
        "Add an <error-page> with <exception-type>java.lang.Throwable</exception-type> and a "
        "<location> to conf/web.xml (and each application's web.xml).",
        _error_page_check,
        _error_page_evidence,
    ),
    "trace": _Spec(
        "high",
        "TRACE can echo request headers back to the client, including authentication material.",
        "Set allowTrace=\"false\" on every Connector (or remove the attribute), then restart Tomcat.",
        lambda d, g: _all_connectors_attr_ok(d, "allowtrace", ("false",), absent_is_ok=True),
        lambda d, g: _connector_evidence(d, "allowTrace"),
    ),
    "server_header": _Spec(
        "medium",
        "The Server header reveals the container and version unless it is replaced.",
        "Set a non-revealing server=\"...\" attribute on every Connector in conf/server.xml.",
        lambda d, g: bool(_connectors(d)) and all(
            (c.get("server") or "").strip()
            and not re.search(r"apache|tomcat|coyote", c.get("server", ""), re.I)
            for c in _connectors(d)
        ),
        lambda d, g: _connector_evidence(d, "server"),
    ),
    # ---- Section 3
    "shutdown_value": _Spec(
        "medium",
        "The default SHUTDOWN command lets anyone who reaches the port stop the server.",
        "Set shutdown=\"<random string>\" on the <Server> element in conf/server.xml.",
        _shutdown_value_ok,
        _shutdown_value_evidence,
    ),
    "shutdown_port": _Spec(
        "high",
        "A listening shutdown port is an attack surface that is not needed on a hardened host.",
        "Set port=\"-1\" on the <Server> element in conf/server.xml to disable the shutdown port.",
        _shutdown_port_ok,
        _shutdown_port_evidence,
    ),
    # ---- Section 4
    "home_perms": _Spec(
        "high", "Write access to the installation lets an attacker replace Tomcat's own files.",
        "chown -R <service account>:<service group> $CATALINA_HOME and remove group write "
        "and all world permissions.",
        *_perm_rule("home", "no_world_no_group_write"),
    ),
    "base_perms": _Spec(
        "high", "Write access to the instance directory lets an attacker alter configuration.",
        "chown -R <service account>:<service group> $CATALINA_BASE and remove group write "
        "and all world permissions.",
        *_perm_rule("base", "no_world_no_group_write"),
    ),
    "conf_dir_perms": _Spec(
        "high", "The configuration directory holds every security-relevant setting.",
        "chown <service account>:<service group> $CATALINA_HOME/conf; chmod g-w,o-rwx $CATALINA_HOME/conf",
        *_perm_rule("dir", "no_world_no_group_write", ("conf",)),
    ),
    "logs_perms": _Spec(
        "low", "World-readable logs disclose request data and errors.",
        "chown <service account>:<service group> $CATALINA_HOME/logs; chmod o-rwx $CATALINA_HOME/logs",
        *_perm_rule("dir", "no_world", ("logs",)),
    ),
    "temp_perms": _Spec(
        "low", "A world-writable temp directory lets another local user plant files Tomcat reads.",
        "chown <service account>:<service group> $CATALINA_HOME/temp; chmod o-rwx $CATALINA_HOME/temp",
        *_perm_rule("dir", "no_world", ("temp",)),
    ),
    "bin_perms": _Spec(
        "high", "Write access to bin lets an attacker replace the startup scripts or libraries.",
        "chown <service account>:<service group> $CATALINA_HOME/bin; chmod g-w,o-rwx $CATALINA_HOME/bin",
        *_perm_rule("dir", "no_world_no_group_write", ("bin",)),
    ),
    "webapps_perms": _Spec(
        "high", "Write access to webapps lets an attacker deploy code.",
        "chown <service account>:<service group> $CATALINA_HOME/webapps; "
        "chmod g-w,o-rwx $CATALINA_HOME/webapps",
        *_perm_rule("dir", "no_world_no_group_write", ("webapps",)),
    ),
    "catalina_properties": _Spec(
        "high", "catalina.properties controls the package.access and class loader security.",
        "chown <service account>:<service group> .../conf/catalina.properties; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "catalina.properties")),
    ),
    "catalina_policy": _Spec(
        "high", "catalina.policy defines the SecurityManager permissions.",
        "chown <service account>:<service group> .../conf/catalina.policy; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "catalina.policy")),
    ),
    "context_xml_perms": _Spec(
        "high", "context.xml can change the container's security defaults.",
        "chown <service account>:<service group> .../conf/context.xml; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "context.xml")),
    ),
    "logging_properties_perms": _Spec(
        "medium", "logging.properties controls where and what Tomcat logs.",
        "chown <service account>:<service group> .../conf/logging.properties; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "logging.properties")),
    ),
    "server_xml_perms": _Spec(
        "high", "server.xml defines connectors, realms and shutdown behaviour.",
        "chown <service account>:<service group> .../conf/server.xml; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "server.xml")),
    ),
    "tomcat_users_perms": _Spec(
        "high", "tomcat-users.xml holds credentials.",
        "chown <service account>:<service group> .../conf/tomcat-users.xml; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "tomcat-users.xml")),
    ),
    "web_xml_perms": _Spec(
        "high", "web.xml carries the container-wide security constraints.",
        "chown <service account>:<service group> .../conf/web.xml; chmod 400 it",
        *_perm_rule("file", "400", ("conf", "web.xml")),
    ),
    "jaspic_perms": _Spec(
        "medium", "jaspic-providers.xml configures the authentication providers.",
        "chown <service account>:<service group> .../conf/jaspic-providers.xml; chmod 600 it",
        *_perm_rule("file", "600", ("conf", "jaspic-providers.xml")),
    ),
    # ---- Section 5
    "secure_realms": _Spec(
        "high", "Memory, JDBC, UserDatabase and JAAS realms are not hardened for production use.",
        "Replace the realm with a secure implementation (DataSourceRealm/JNDIRealm over a "
        "protected credential store) in conf/server.xml.",
        _secure_realms_ok,
        _secure_realms_evidence,
    ),
    "lockout_realms": _Spec(
        "medium", "Without a LockOutRealm an attacker can brute-force credentials indefinitely.",
        "Wrap the realm in a LockOutRealm in conf/server.xml (see the document's example).",
        _lockout_ok,
        _lockout_evidence,
    ),
    # ---- Section 6
    "client_cert": _Spec(
        "medium", "Client certificates bind a session to a credential that cannot be replayed.",
        "Set clientAuth=\"true\" and certificateVerification=\"required\" on the TLS Connector.",
        _client_cert_ok,
        _client_cert_evidence,
    ),
    "ssl_enabled": _Spec(
        "high", "Sensitive traffic must not cross the network unencrypted.",
        "Set SSLEnabled=\"true\" on every Connector that carries sensitive information.",
        _ssl_enabled_ok,
        lambda d, g: _connector_evidence(d, "SSLEnabled"),
    ),
    "scheme": _Spec(
        "medium", "A wrong scheme makes applications build the wrong absolute URLs and cookies.",
        "Set scheme=\"http\" on plain connectors and scheme=\"https\" on TLS connectors.",
        _scheme_ok,
        _scheme_evidence,
    ),
    "secure_flag": _Spec(
        "medium", "The secure flag tells applications whether the request arrived over TLS.",
        "Set secure=\"true\" on SSL connectors and secure=\"false\" on the others.",
        _secure_flag_ok,
        _secure_flag_evidence,
    ),
    "ssl_protocol": _Spec(
        "high", "Old TLS versions and SSLv3 are cryptographically broken.",
        "Set sslProtocol=\"TLSv1.2+TLSv1.3\" (or TLSv1.2 / TLSv1.3) on every SSL connector.",
        _ssl_protocol_ok,
        _ssl_protocol_evidence,
    ),
    "max_post_size": _Spec(
        "medium", "An unbounded POST body can exhaust memory and disk (denial of service).",
        "Set maxPostSize=\"2097152\" (2 MB) or lower on every Connector.",
        _max_post_ok,
        _max_post_evidence,
    ),
    # ---- Section 7
    "app_logging": _Spec(
        "low", "Per-application logging keeps each application's events separable.",
        "Place a logging.properties in each application's WEB-INF/classes.",
        _app_logging_ok,
        _app_logging_evidence,
    ),
    "log_handlers": _Spec(
        "medium", "Without a file handler application logs are lost when the console closes.",
        "Add FileHandler or AsyncFileHandler entries to the handlers= line in logging.properties.",
        _handlers_ok,
        _handlers_evidence,
    ),
    "access_log_class": _Spec(
        "medium", "An AccessLogValve records who requested what.",
        "Add <Valve className=\"org.apache.catalina.valves.AccessLogValve\" .../> to each context.xml.",
        _access_log_ok,
        _access_log_evidence,
    ),
    "log_dir_context": _Spec(
        "low", "The AccessLogValve directory must be owned by the service account with o-rwx.",
        "chown the AccessLogValve directory to the service account and chmod o-rwx it.",
        _log_dir_context_ok,
        _log_dir_context_evidence,
    ),
    "log_pattern": _Spec(
        "low", "A complete access-log pattern is what makes the log useful for forensics.",
        "Set pattern=\"%h %t %H cookie:%{SESSIONID}c request:%{SESSIONID}r %m %U %s %q %r\".",
        _log_pattern_ok,
        _log_pattern_evidence,
    ),
    "log_dir_logging": _Spec(
        "low", "A world-readable log directory discloses application data.",
        "chown <service account>:<service group> <log directory>; chmod o-rwx <log directory>",
        _log_dirs_ok,
        _log_dirs_evidence,
    ),
    "log_file_size": _Spec(
        "low", "An unbounded log file can fill the partition and stop the service.",
        "Set java.util.logging.FileHandler.limit in logging.properties to a value below the "
        "partition size.",
        _log_file_size_ok,
        _log_file_size_evidence,
    ),
    # ---- Section 8
    "package_access": _Spec(
        "high", "package.access is what stops a web application from reaching container internals.",
        "Set package.access=sun.,org.apache.catalina.,org.apache.coyote.,org.apache.jasper.,"
        "org.apache.tomcat. in catalina.properties.",
        _package_access_ok,
        _package_access_evidence,
    ),
    # ---- Section 9
    "security_manager": _Spec(
        "medium", "The SecurityManager enforces catalina.policy on deployed applications.",
        "Start Tomcat with -security and maintain conf/catalina.policy. Tomcat 10.1 on "
        "Java 17+ removed the SecurityManager, which is why the 10.1 document dropped it.",
        _security_manager_ok,
        _security_manager_evidence,
    ),
    "auto_deploy": _Spec(
        "medium", "autoDeploy lets a file dropped into webapps become live code.",
        "Set autoDeploy=\"false\" on the <Host> element in conf/server.xml.",
        _auto_deploy_ok,
        _auto_deploy_evidence,
    ),
    "deploy_on_startup": _Spec(
        "medium", "deployOnStartup deploys whatever is on disk at start time.",
        "Set deployOnStartup=\"false\" on the <Host> element in conf/server.xml.",
        _deploy_on_startup_ok,
        _deploy_on_startup_evidence,
    ),
    # ---- Section 10
    "separate_partition": _manual_spec(
        "low", "MANUAL: a full web-content partition must not take the Tomcat system files with it.",
        "Move web content to its own partition and point appBase at it.",
        _separate_partition_evidence,
    ),
    "admin_app_access": _Spec(
        "high", "The administration application must not be reachable from the whole network.",
        "Add <Valve className=\"org.apache.catalina.valves.RemoteAddrValve\" allow=\"...\"/> "
        "to the administration context in conf/server.xml.",
        _admin_app_ok,
        _admin_app_evidence,
    ),
    "manager_access": _manual_spec(
        "medium", "MANUAL: confirm manager.xml restricts access with a RemoteAddrValve.",
        "Add a RemoteAddrValve with an explicit allow list to the manager context.",
        _manager_access_evidence,
    ),
    "manager_ssl": _Spec(
        "medium", "Credentials for the manager must not cross the network in clear text.",
        "Set <transport-guarantee>CONFIDENTIAL</transport-guarantee> in the manager web.xml.",
        _manager_ssl_ok,
        _manager_ssl_evidence,
    ),
    "manager_rename": _Spec(
        "low", "A renamed manager is harder to find and attack.",
        "Rename the manager application and update its docBase.",
        _manager_renamed_ok,
        _manager_rename_evidence,
    ),
    "strict_servlet": _Spec(
        "medium", "Strict servlet compliance closes lenient parsing behaviours.",
        "Add -Dorg.apache.catalina.STRICT_SERVLET_COMPLIANCE=true to the startup script.",
        lambda d, g: _property_set(_startup_scripts(d),
                                   "org.apache.catalina.STRICT_SERVLET_COMPLIANCE", "true"),
        _catalina_sh_evidence("org.apache.catalina.STRICT_SERVLET_COMPLIANCE", "true"),
    ),
    "recycle_facades": _Spec(
        "medium", "Recycling request/response facades prevents state leaking between requests.",
        "Add -Dorg.apache.catalina.connector.RECYCLE_FACADES=true to the startup script.",
        lambda d, g: _property_set(_startup_scripts(d),
                                   "org.apache.catalina.connector.RECYCLE_FACADES", "true"),
        _catalina_sh_evidence("org.apache.catalina.connector.RECYCLE_FACADES", "true"),
    ),
    "path_delimiters": _Spec(
        "medium", "Extra path delimiters enable path traversal and filter bypass.",
        "Add -Dorg.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH=false and "
        "-Dorg.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH=false to setenv.sh.",
        lambda d, g: (
            _property_set(_startup_scripts(d),
                          "org.apache.catalina.connector.CoyoteAdapter.ALLOW_BACKSLASH", "false")
            and _property_set(_startup_scripts(d),
                              "org.apache.tomcat.util.buf.UDecoder.ALLOW_ENCODED_SLASH", "false")
        ),
        _catalina_sh_evidence("ALLOW_BACKSLASH / ALLOW_ENCODED_SLASH", "false"),
    ),
    "custom_header_status": _Spec(
        "medium", "Custom status messages can echo attacker-controlled text back in the response.",
        "Add -Dorg.apache.coyote.USE_CUSTOM_STATUS_MSG_IN_HEADER=false to the startup script.",
        lambda d, g: _property_set(_startup_scripts(d),
                                   "org.apache.coyote.USE_CUSTOM_STATUS_MSG_IN_HEADER", "false"),
        _catalina_sh_evidence("org.apache.coyote.USE_CUSTOM_STATUS_MSG_IN_HEADER", "false"),
    ),
    "connection_timeout": _Spec(
        "medium", "A long connection timeout lets a slow client hold a worker thread.",
        "Set connectionTimeout=\"60000\" (or lower) on every Connector.",
        _connection_timeout_ok,
        _connection_timeout_evidence,
    ),
    "max_http_header": _Spec(
        "medium", "A large header buffer is a memory-exhaustion lever.",
        "Set maxHttpHeaderSize=\"8192\" on every Connector.",
        _max_http_header_ok,
        _max_http_header_evidence,
    ),
    "force_ssl_all": _Spec(
        "high", "Applications must not be reachable over plain HTTP.",
        "Set <transport-guarantee>CONFIDENTIAL</transport-guarantee> in conf/web.xml.",
        _force_ssl_all_ok,
        _force_ssl_all_evidence,
    ),
    "symbolic_link": _Spec(
        "high", "allowLinking lets an application read files outside its own directory.",
        "Set allowLinking=\"false\" (or remove it) in every context.xml.",
        lambda d, g: _context_attr_ok(d, "allowlinking"),
        lambda d, g: _context_attr_evidence(d, "allowLinking"),
    ),
    "privileged": _Spec(
        "high", "A privileged context can use container internals (the manager is the exception).",
        "Set privileged=\"false\" in every application context.xml.",
        lambda d, g: _context_attr_ok(d, "privileged", exempt=SYSTEM_APPS),
        lambda d, g: _context_attr_evidence(d, "privileged"),
    ),
    "cross_context": _Spec(
        "high", "crossContext lets one application dispatch into another's context.",
        "Set crossContext=\"false\" (or remove it) in every context.xml.",
        lambda d, g: _context_attr_ok(d, "crosscontext"),
        lambda d, g: _context_attr_evidence(d, "crossContext"),
    ),
    "enable_lookups": _Spec(
        "medium", "DNS lookups per request are slow and leak request timing.",
        "Set enableLookups=\"false\" on every Connector.",
        _enable_lookups_ok,
        lambda d, g: _connector_evidence(d, "enableLookups"),
    ),
    "memory_leak": _Spec(
        "medium", "The JreMemoryLeakPreventionListener prevents classloader leaks on redeploy.",
        "Uncomment the JreMemoryLeakPreventionListener in conf/server.xml.",
        _memory_leak_ok,
        _memory_leak_evidence,
    ),
    "security_lifecycle": _Spec(
        "high", "The SecurityLifecycleListener refuses to start Tomcat as root or with a weak umask.",
        "Uncomment the SecurityLifecycleListener and set checkedOsUsers and minimumUmask.",
        _security_lifecycle_ok,
        _security_lifecycle_evidence,
    ),
    "log_effective_webxml": _Spec(
        "low", "The effective web.xml and metadata-complete make deployments deterministic.",
        "Set logEffectiveWebXml=\"true\" in each context.xml and metadata-complete=\"true\" in "
        "each web.xml.",
        _log_effective_webxml_ok,
        _log_effective_webxml_evidence,
    ),
    "manager_password_encryption": _manual_spec(
        "high", "MANUAL: the manager must not accept plain-text passwords.",
        "Set the manager login-config auth-method to DIGEST and give the realm a digest attribute.",
        _manager_password_evidence,
    ),
    "limit_http_methods": _Spec(
        "medium", "PUT and DELETE on the default servlet allow file writes over HTTP.",
        "Keep the DefaultServlet readonly init-param at true in conf/web.xml.",
        _limit_methods_ok,
        _limit_methods_evidence,
    ),
}


# ========================= BUILD =========================

def _status_label(gate: str, manual: bool) -> str:
    if gate in ("7", "8"):
        return "Not Scored" if manual else "Scored"
    return "Manual" if manual else "Automated"


def build_rules(gate: str) -> List[TomcatCISRule]:
    inventory = INVENTORIES.get(gate)
    if inventory is None:
        raise ValueError(f"Unknown Tomcat gate: {gate}")
    rules = []
    for section, level, manual, scored, key, title in inventory.CONTROLS:
        spec = SPECS.get(key)
        if spec is None:
            raise KeyError(f"No check specification for Tomcat key {key}")
        rules.append(TomcatCISRule(
            id=f"TOMCAT-{gate}-{section}",
            cis_section=section,
            title=title,
            severity=spec.severity,
            level=level,
            rationale=spec.rationale,
            remediation=spec.remediation,
            check=spec.check,
            evidence=spec.evidence,
            manual=manual,
            scored=scored and not manual,
            status_label=_status_label(gate, manual),
            gate=gate,
        ))
    return rules


def build_all_tomcat_cis_rules() -> List[TomcatCISRule]:
    rules = []
    for gate in INVENTORIES:
        rules.extend(build_rules(gate))
    return rules


def build_tomcat_cis_rules(gate: str = "10.1") -> List[TomcatCISRule]:
    return build_rules(gate)


def benchmark_version_for(gate: str) -> str:
    return BENCHMARK_VERSIONS.get(gate, BENCHMARK_VERSIONS["10.1"])


def filter_rules_by_profile(rules: List[TomcatCISRule], profile: str) -> List[TomcatCISRule]:
    if profile == "FULL":
        return list(rules)
    return [r for r in rules if r.level == "L1"]


def detect_gate(version: str) -> str:
    """Map a Tomcat version string to the benchmark edition that covers it.

    "10.1.24" -> "10.1"; "10.0.x" -> "10"; "9.0.x" -> "9"; "8.5.x" -> "8";
    "7.0.x" -> "7".  An unknown major falls back to the newest document, and
    the caller reports that the fallback was used.
    """
    match = re.search(r"(\d+)(?:\.(\d+))?", version or "")
    if not match:
        return "10.1"
    major, minor = match.group(1), match.group(2)
    if major == "10" and minor == "1":
        return "10.1"
    if major in ("10", "9", "8", "7"):
        return major
    return "10.1"


def evaluate_compliance(data: Dict[str, str], rules: List[TomcatCISRule],
                        gate: str = "10.1") -> Dict[str, object]:
    findings = []
    passed = failed = manual_checks = not_scored = 0
    total_weighted = passed_weighted = 0

    for rule in rules:
        if rule.manual:
            manual_checks += 1
            try:
                evidence = rule.evidence(data, gate)
            except Exception as exc:  # noqa: BLE001 - evidence must never break the audit
                evidence = f"Error collecting evidence: {exc}"
            findings.append({
                "id": rule.id, "cis_section": rule.cis_section, "title": rule.title,
                "severity": rule.severity, "level": rule.level,
                "compliant": False, "manual": True, "scored": False,
                "status": "skipped", "status_label": rule.status_label,
                "evidence": (f"SKIPPED - manual verification required. {rule.remediation}\n\n"
                             f"Collected evidence:\n{evidence}")[:1000],
                "rationale": rule.rationale, "remediation": rule.remediation,
            })
            continue

        try:
            compliant = rule.check(data, gate)
            evidence = rule.evidence(data, gate)
        except Exception as exc:  # noqa: BLE001
            compliant = False
            evidence = f"Error evaluating rule: {exc}"

        if not rule.scored:
            not_scored += 1
        else:
            weight = SEVERITY_WEIGHT.get(rule.severity, 1)
            total_weighted += weight
            if compliant:
                passed += 1
                passed_weighted += weight
            else:
                failed += 1

        findings.append({
            "id": rule.id, "cis_section": rule.cis_section, "title": rule.title,
            "severity": rule.severity, "level": rule.level,
            "compliant": compliant, "manual": False, "scored": rule.scored,
            "status": "pass" if compliant else "fail",
            "status_label": rule.status_label,
            "evidence": (evidence or "")[:1000],
            "rationale": rule.rationale, "remediation": rule.remediation,
        })

    scored_total = passed + failed
    compliance_pct = (passed / scored_total * 100) if scored_total else 0.0
    weighted = (passed_weighted / total_weighted * 100) if total_weighted else 0.0

    return {
        "summary": {
            "total_rules": len(rules),
            "total_rules_scored": scored_total,
            "manual_checks": manual_checks,
            "not_scored_checks": not_scored,
            "passed_scored": passed,
            "failed_scored": failed,
            "compliance_pct": round(compliance_pct, 2),
            "weighted_compliance_pct": round(weighted, 2),
        },
        "findings": findings,
    }
