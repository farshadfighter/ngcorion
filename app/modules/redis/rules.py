"""
Redis audit rules after the CIS Redis Benchmark.

Sections: 1 installation, 2 network, 3 authentication, 4 dangerous commands,
5 persistence and logging, 6 file permissions, 7 ACL.

A check reads the live configuration (`CONFIG GET`), the configuration file, the
ACL list, a file mode or the process owner. A section that did not come back is
reported as not evaluated by the engine, never as compliant. Checks that cannot
be decided from a dump (which networks may reach the port, whether persistence
is wanted) are manual and say what to review.
"""

import re
from typing import Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, json_section, section

BENCHMARK = "CIS Redis Benchmark"
JSON_SECTIONS = frozenset({"REDIS_CONFIG"})


# ── the configuration as the audit sees it ────────────────────────────────

def _conf_file(dump: str) -> Dict[str, str]:
    """name -> value from the configuration file (comments and file headers skipped)."""
    out: Dict[str, str] = {}
    for line in section(dump, "REDIS_CONF").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "###FILE:")):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        name, value = parts[0].lower(), parts[1].strip().strip('"')
        if name == "rename-command":
            out[name] = (out.get(name, "") + "\n" + value).strip()
        elif name in ("requirepass", "masterauth"):
            out[name] = "[set]" if value else ""
        else:
            out[name] = value
    return out


def _config(dump: str) -> Dict[str, str]:
    """The live configuration over the file's: the live value is what the server runs."""
    merged = _conf_file(dump)
    live = json_section(dump, "REDIS_CONFIG")
    if isinstance(live, dict):
        merged.update({k: v for k, v in live.items() if v is not None})
    return merged


def _get(dump: str, name: str) -> Optional[str]:
    return _config(dump).get(name)


def _files(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "REDIS_FILES").splitlines():
        if "|" not in line:
            continue
        path, _, rest = line.partition("|")
        parts = rest.split("|")
        if len(parts) == 3:
            out[path.strip()] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return out


def _mode_ok(mode: Optional[str], max_mode: int) -> bool:
    try:
        return mode is not None and int(mode, 8) <= max_mode
    except (TypeError, ValueError):
        return False


def _procs(dump: str) -> List[str]:
    return [ln for ln in section(dump, "REDIS_PROC").splitlines() if "|" in ln]


def _account(dump: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in section(dump, "REDIS_ACCOUNT").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _modules(dump: str) -> List[str]:
    return [ln.split(":", 1)[1].strip() for ln in section(dump, "REDIS_MODULES").splitlines()
            if ln.startswith("module:")]


def _acl_lines(dump: str) -> List[str]:
    return [ln for ln in section(dump, "REDIS_USERS").splitlines() if ln.startswith("user ")]


def _acl_parts(line: str) -> List[str]:
    return line.split()


# ── individual judgments ──────────────────────────────────────────────────

def _version(dump: str) -> Optional[tuple]:
    m = re.search(r"redis_version:(\d+)\.(\d+)", section(dump, "REDIS_VERSION"))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _version_ok(dump: str) -> bool:
    v = _version(dump)
    return bool(v) and v >= (7, 0)


def _not_root(dump: str) -> bool:
    procs = _procs(dump)
    return bool(procs) and procs[0].split("|")[0] != "root"


def _protected_mode(dump: str) -> bool:
    return (_get(dump, "protected-mode") or "").lower() == "yes"


def _bind_ok(dump: str) -> bool:
    """Every address kept by the bind line is a specific one. Redis 7 writes a
    removed default address with a leading "-" (127.0.0.1 -::1), so those
    tokens are skipped rather than read as an open bind."""
    value = (_get(dump, "bind") or "").strip()
    if not value or value == "*":
        return _protected_mode(dump)
    kept = [token for token in value.split() if not token.startswith("-")]
    if not kept:
        return _protected_mode(dump)
    return all(token not in ("*", "0.0.0.0", "::") for token in kept)


def _unixsocket_perm(dump: str) -> bool:
    return (_get(dump, "unixsocketperm") or "0") in ("700", "770", "600")


def _tls_ok(dump: str) -> bool:
    return (_get(dump, "tls-port") or "0") not in ("0", "")


def _has_password(dump: str) -> bool:
    return bool(_get(dump, "requirepass")) or any(
        "nopass" not in _acl_parts(ln) and "on" in _acl_parts(ln)
        for ln in _acl_lines(dump) if _acl_parts(ln)[1:2] not in (["default"],)
    )


def _is_replica(dump: str) -> bool:
    info = section(dump, "REDIS_VERSION")
    return "role:slave" in info or "role:replica" in info


def _masterauth_ok(dump: str) -> bool:
    return bool(_get(dump, "masterauth")) or not _is_replica(dump)


def _default_user_open(dump: str) -> bool:
    for line in _acl_lines(dump):
        parts = _acl_parts(line)
        if len(parts) > 1 and parts[1] == "default":
            return "on" in parts and "nopass" in parts
    return False


def _unrestricted_users(dump: str) -> List[str]:
    out = []
    for line in _acl_lines(dump):
        parts = _acl_parts(line)
        name = parts[1] if len(parts) > 1 else "?"
        if name == "default" and "nopass" in parts:
            continue
        if "~*" in parts and "+@all" in parts and "on" in parts:
            out.append(name)
    return out


def _renamed_count(dump: str) -> int:
    value = _get(dump, "rename-command") or ""
    return len([ln for ln in value.splitlines() if ln.strip()])


def _debug_ok(dump: str) -> bool:
    return (_get(dump, "enable-debug-command") or "no").lower() in ("no", "local")


def _module_ok(dump: str) -> bool:
    return (_get(dump, "enable-module-command") or "no").lower() == "no"


def _loglevel_ok(dump: str) -> bool:
    return (_get(dump, "loglevel") or "").lower() in ("notice", "verbose", "debug")


def _maxmemory_ok(dump: str) -> bool:
    value = _get(dump, "maxmemory") or "0"
    return value not in ("0", "", "[set]")


def _conf_mode_ok(dump: str) -> bool:
    for path, meta in _files(dump).items():
        if path.endswith(".conf"):
            return _mode_ok(meta.get("mode"), 0o640)
    return False


def _data_dir(dump: str):
    """The data directory: the `dir` setting's path, else the first path that is
    not a configuration file."""
    files = _files(dump)
    configured = _get(dump, "dir")
    if configured and configured in files:
        return configured, files[configured]
    for path, meta in files.items():
        if not path.endswith(".conf"):
            return path, meta
    return None, None


def _dir_mode_ok(dump: str) -> bool:
    _path, meta = _data_dir(dump)
    return bool(meta) and _mode_ok(meta.get("mode"), 0o750)


def _aclfile_mode_ok(dump: str) -> bool:
    aclfile = _get(dump, "aclfile") or ""
    if not aclfile:
        return True
    for path, meta in _files(dump).items():
        if path == aclfile:
            return _mode_ok(meta.get("mode"), 0o600)
    return False


# ── registration helper ───────────────────────────────────────────────────

def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"REDIS-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []
    C = ["REDIS_CONFIG", "REDIS_CONF"]

    # 1 Installation ─────────────────────────────────────────────────────────
    _rule(rules, "1.1", "Redis is a supported release (7.0 or newer)", "medium",
          _version_ok, lambda d: _version_text(d),
          "Upgrade to a supported Redis release; older releases no longer receive security fixes.",
          ["REDIS_VERSION"])

    _rule(rules, "1.2", "Redis is not running as root", "high",
          _not_root, lambda d: "process owner: " + (_procs(d)[0].split("|")[0] if _procs(d) else "not found"),
          "Run redis-server as an unprivileged account (redis).", ["REDIS_PROC"])

    _rule(rules, "1.3", "Redis runs under a dedicated service account", "low",
          lambda d: True, lambda d: "process owner: " + (_procs(d)[0].split("|")[0] if _procs(d) else "not found"),
          "Give Redis its own account so a compromise is bounded by that account's files.",
          ["REDIS_PROC"], level="L2", manual=True)

    # 2 Network ──────────────────────────────────────────────────────────────
    _rule(rules, "2.1", "Protected mode is on", "high",
          _protected_mode, lambda d: f"protected-mode = {_get(d, 'protected-mode')}",
          "Set protected-mode yes unless the instance is reachable only from trusted hosts.", C)

    _rule(rules, "2.2", "Redis does not listen on every interface", "high",
          _bind_ok, lambda d: f"bind = {_get(d, 'bind')}",
          "Bind to 127.0.0.1 or the specific private addresses the application uses.", C)

    _rule(rules, "2.3", "The port is reachable only from trusted networks", "high",
          lambda d: True, lambda d: f"port = {_get(d, 'port')}, bind = {_get(d, 'bind')}",
          "Firewall the Redis port to the application hosts; binding alone does not stop a "
          "misconfigured rule.", C, level="L2", manual=True)

    _rule(rules, "2.4", "A unix socket serves local clients", "low",
          lambda d: bool(_get(d, "unixsocket")), lambda d: f"unixsocket = {_get(d, 'unixsocket')}",
          "Set unixsocket and unixsocketperm 700 so local clients need no TCP listener.", C,
          level="L2", manual=True)

    _rule(rules, "2.5", "The unix socket is not world-accessible", "medium",
          _unixsocket_perm, lambda d: f"unixsocketperm = {_get(d, 'unixsocketperm')}",
          "Set unixsocketperm 700.", C, level="L2")

    _rule(rules, "2.6", "TLS is enabled when clients connect over the network", "medium",
          _tls_ok, lambda d: f"tls-port = {_get(d, 'tls-port')}",
          "Set tls-port and the certificate files so credentials and data are not sent in clear text.",
          C, level="L2")
    _rule(rules, "2.7", "TLS clients must present a certificate", "medium",
          lambda d: (_get(d, "tls-auth-clients") or "yes").lower() == "yes",
          lambda d: f"tls-auth-clients = {_get(d, 'tls-auth-clients')}",
          "Set tls-auth-clients yes so only clients with a certificate signed by the CA connect.",
          C, level="L2")
    _rule(rules, "2.8", "TLS 1.2 or newer is required", "medium",
          _tls_version_ok, lambda d: f"tls-protocols = {_get(d, 'tls-protocols')}",
          "Set tls-protocols \"TLSv1.2 TLSv1.3\".", C, level="L2")
    _rule(rules, "2.9", "The TLS certificate files are configured", "medium",
          lambda d: bool(_get(d, "tls-cert-file") and _get(d, "tls-key-file")
                         and _get(d, "tls-ca-cert-file")),
          lambda d: f"tls-cert-file = {_get(d, 'tls-cert-file')}",
          "Set tls-cert-file, tls-key-file and tls-ca-cert-file.", C, level="L2")

    # 3 Authentication ───────────────────────────────────────────────────────
    _rule(rules, "3.1", "A password is required (requirepass or an ACL user)", "high",
          _has_password, lambda d: _auth_text(d),
          "Set requirepass (or define ACL users) so an open port is not an open database.", C)

    _rule(rules, "3.2", "Replication uses a password", "medium",
          _masterauth_ok, lambda d: f"masterauth {'set' if _get(d, 'masterauth') else 'not set'}",
          "Set masterauth (or an ACL replica user) so a replica cannot be fed by anyone.", C, level="L2")

    _rule(rules, "3.3", "The default user cannot run without a password", "high",
          lambda d: not _default_user_open(d), lambda d: _default_user_line(d),
          "In the ACL, require a password for the default user or disable it (user default off).",
          ["REDIS_USERS"])

    _rule(rules, "3.4", "No ACL user has every key and every command", "high",
          lambda d: not _unrestricted_users(d),
          lambda d: "unrestricted users: " + (", ".join(_unrestricted_users(d)) or "none"),
          "Give each ACL user only the keys and commands it needs; '~* &* +@all' is a full account.",
          ["REDIS_USERS"])

    # 4 Dangerous commands ───────────────────────────────────────────────────
    _rule(rules, "4.1", "Dangerous commands are renamed or disabled", "high",
          lambda d: _renamed_count(d) > 0, lambda d: f"rename-command lines = {_renamed_count(d)}",
          "Rename FLUSHALL, FLUSHDB, CONFIG, DEBUG, MODULE, SHUTDOWN and KEYS to an empty string "
          "or an unguessable name.", C)

    _rule(rules, "4.2", "The debug command is disabled", "medium",
          _debug_ok, lambda d: f"enable-debug-command = {_get(d, 'enable-debug-command')}",
          "Set enable-debug-command no (Redis 7).", C, level="L2")

    _rule(rules, "4.3", "Loading modules is disabled", "medium",
          _module_ok, lambda d: f"enable-module-command = {_get(d, 'enable-module-command')}",
          "Set enable-module-command no unless a module is required.", C, level="L2")

    _rule(rules, "4.5", "No module is loaded into the server", "high",
          lambda d: not _modules(d), lambda d: "modules: " + (", ".join(_modules(d)) or "none"),
          "Remove loadmodule from the configuration unless the module is required and reviewed; a "
          "module runs arbitrary code inside Redis.", ["REDIS_MODULES"])
    _rule(rules, "4.6", "Protected configuration changes are disabled", "medium",
          lambda d: (_get(d, "enable-protected-configs") or "no").lower() == "no",
          lambda d: f"enable-protected-configs = {_get(d, 'enable-protected-configs')}",
          "Set enable-protected-configs no so the data directory and other sensitive settings "
          "cannot be changed at run time.", C, level="L2")
    _rule(rules, "4.7", "The Lua time limit is set", "low",
          lambda d: bool(_get(d, "busy-reply-threshold") or _get(d, "lua-time-limit")),
          lambda d: f"busy-reply-threshold = {_get(d, 'busy-reply-threshold')}, "
                    f"lua-time-limit = {_get(d, 'lua-time-limit')}",
          "Set busy-reply-threshold (or lua-time-limit) so a runaway script is stopped.", C, level="L2")
    _rule(rules, "4.4", "KEYS is not granted to untrusted users", "medium",
          lambda d: True, lambda d: "ACL users: " + str(len(_acl_lines(d))),
          "Grant SCAN instead of KEYS; KEYS blocks the server on a large keyspace.", ["REDIS_USERS"],
          level="L2", manual=True)

    # 5 Persistence and logging ──────────────────────────────────────────────
    _rule(rules, "5.1", "The log level is notice or more verbose", "low",
          _loglevel_ok, lambda d: f"loglevel = {_get(d, 'loglevel')}",
          "Set loglevel notice so security events are recorded.", C, level="L2")

    _rule(rules, "5.2", "Logs are kept (logfile or the journal)", "low",
          lambda d: True, lambda d: f"logfile = {_get(d, 'logfile')}",
          "Set logfile (or run under systemd and read the journal).", C, level="L2", manual=True)

    _rule(rules, "5.3", "Persistence is a deliberate choice", "low",
          lambda d: True, lambda d: f"appendonly = {_get(d, 'appendonly')}, save = {_get(d, 'save')}",
          "Decide persistence on purpose: appendonly yes for durability, or no save for a pure cache.",
          C, level="L2", manual=True)

    _rule(rules, "5.4", "A memory limit is set", "low",
          _maxmemory_ok, lambda d: f"maxmemory = {_get(d, 'maxmemory')}",
          "Set maxmemory and maxmemory-policy so Redis cannot exhaust the host's memory.", C, level="L2")
    _rule(rules, "5.5", "The slow log is enabled", "low",
          lambda d: (_get(d, "slowlog-log-slower-than") or "") not in ("", "-1"),
          lambda d: f"slowlog-log-slower-than = {_get(d, 'slowlog-log-slower-than')}",
          "Set slowlog-log-slower-than (10000) and slowlog-max-len so expensive commands are "
          "recorded.", C, level="L2")
    _rule(rules, "5.6", "The latency monitor is enabled", "low",
          lambda d: bool(_get(d, "latency-monitor-threshold")) and _get(d, "latency-monitor-threshold") != "0",
          lambda d: f"latency-monitor-threshold = {_get(d, 'latency-monitor-threshold')}",
          "Set latency-monitor-threshold to 100 so a spike is recorded.", C, level="L2")
    _rule(rules, "5.7", "Logs go to syslog or a file", "low",
          lambda d: (_get(d, "syslog-enabled") or "no").lower() == "yes" or bool(_get(d, "logfile")),
          lambda d: f"syslog-enabled = {_get(d, 'syslog-enabled')}, logfile = {_get(d, 'logfile')}",
          "Set syslog-enabled yes (or a logfile) so Redis logs leave the process.", C, level="L2")

    # 6 File permissions ─────────────────────────────────────────────────────
    _rule(rules, "6.1", "The configuration file is not readable by others", "high",
          _conf_mode_ok, lambda d: _file_evidence(d, ".conf"),
          "chmod 640 the redis configuration file (it may hold the password).", ["REDIS_FILES"])

    _rule(rules, "6.2", "The data directory is not accessible to others", "high",
          _dir_mode_ok, lambda d: _dir_evidence(d),
          "chmod 750 the data directory; the RDB/AOF files hold the entire dataset.", ["REDIS_FILES"])

    _rule(rules, "6.3", "The ACL file is readable only by Redis", "medium",
          _aclfile_mode_ok, lambda d: f"aclfile = {_get(d, 'aclfile') or 'not set'}",
          "chmod 600 the ACL file (it holds the users' password hashes).", ["REDIS_FILES", "REDIS_CONF"],
          level="L2")
    _rule(rules, "6.4", "The redis account has a restrictive umask", "medium",
          _umask_ok, lambda d: f"umask = {_account(d).get('umask', 'unknown')}",
          "Set umask 007 (or 027) for the redis account so the dump files are not world-readable.",
          ["REDIS_ACCOUNT"], level="L2")
    _rule(rules, "6.5", "The redis account has no login shell", "medium",
          _shell_ok, lambda d: f"shell = {_account(d).get('shell', 'unknown')}",
          "Set the redis account's shell to /usr/sbin/nologin.", ["REDIS_ACCOUNT"], level="L2")

    _rule(rules, "7.2", "A replica is read-only", "medium",
          lambda d: (_get(d, "replica-read-only") or "yes").lower() == "yes",
          lambda d: f"replica-read-only = {_get(d, 'replica-read-only')}",
          "Keep replica-read-only yes so a replica cannot be written to directly.", C, level="L2")
    _rule(rules, "7.3", "Writes need a healthy replica set", "low",
          lambda d: _min_replicas_ok(d), lambda d: f"min-replicas-to-write = {_get(d, 'min-replicas-to-write')}",
          "Set min-replicas-to-write and min-replicas-max-lag so a partitioned master stops taking "
          "writes.", C, level="L2")
    _rule(rules, "7.4", "Cluster mode is off unless the deployment needs it", "low",
          lambda d: (_get(d, "cluster-enabled") or "no").lower() == "no",
          lambda d: f"cluster-enabled = {_get(d, 'cluster-enabled')}",
          "Leave cluster-enabled no on a standalone instance.", C, level="L2")
    _rule(rules, "7.5", "A client limit is set", "low",
          lambda d: bool(_get(d, "maxclients")) and (_get(d, "maxclients") or "0") != "0",
          lambda d: f"maxclients = {_get(d, 'maxclients')}",
          "Set maxclients to a number the host can serve.", C, level="L2")
    _rule(rules, "7.6", "Client output buffers are limited", "low",
          lambda d: bool(_get(d, "client-output-buffer-limit")),
          lambda d: f"client-output-buffer-limit = {_get(d, 'client-output-buffer-limit')}",
          "Set client-output-buffer-limit so one slow client cannot exhaust memory.", C, level="L2")
    _rule(rules, "7.7", "Dump payloads are sanitised", "medium",
          lambda d: (_get(d, "sanitize-dump-payload") or "no").lower() in ("yes", "clients", "always"),
          lambda d: f"sanitize-dump-payload = {_get(d, 'sanitize-dump-payload')}",
          "Set sanitize-dump-payload yes so a corrupted RDB cannot make the server read out of "
          "bounds.", C, level="L2")

    return rules


def _tls_version_ok(dump: str) -> bool:
    """Every protocol listed must be TLS 1.2 or 1.3; listing them next to an old one
    does not make the old one acceptable."""
    value = (_get(dump, "tls-protocols") or "").strip()
    if not value:
        return True
    tokens = [t.strip("\"' ").upper().replace(" ", "") for t in value.split()]
    return all(t in ("TLSV1.2", "TLSV1.3") for t in tokens if t)


def _umask_ok(dump: str) -> bool:
    """The mask the server process runs with: systemd's UMask if it is set, else
    the account's shell umask. Either one that blocks group and other access is
    enough - the files Redis writes are the dump files, not the shell's."""
    account = _account(dump)
    for key in ("service_umask", "umask"):
        try:
            mask = int(account.get(key) or "", 8)
        except (TypeError, ValueError):
            continue
        if mask & 0o027 == 0o027:
            return True
    return False


def _shell_ok(dump: str) -> bool:
    shell = _account(dump).get("shell", "")
    return shell.endswith(("nologin", "false")) or shell in ("/bin/sync", "/sbin/nologin")


def _min_replicas_ok(dump: str) -> bool:
    if (_get(dump, "cluster-enabled") or "no").lower() == "yes":
        return True
    value = _get(dump, "min-replicas-to-write")
    return value is not None


def _version_text(dump: str) -> str:
    m = re.search(r"redis_version:(\S+)", section(dump, "REDIS_VERSION"))
    return f"redis_version = {m.group(1)}" if m else "no version"


def _auth_text(dump: str) -> str:
    return (f"requirepass {'set' if _get(dump, 'requirepass') else 'not set'}, "
            f"ACL users: {len(_acl_lines(dump))}")


def _default_user_line(dump: str) -> str:
    for line in _acl_lines(dump):
        if _acl_parts(line)[1:2] == ["default"]:
            return line[:160]
    return "no default user line"


def _file_evidence(dump: str, suffix: str) -> str:
    for path, meta in _files(dump).items():
        if path.endswith(suffix):
            return f"{path} mode {meta.get('mode')}"
    return "configuration file not found"


def _dir_evidence(dump: str) -> str:
    path, meta = _data_dir(dump)
    return f"{path} mode {meta.get('mode')}" if meta else "data directory not found"


# ── the version gate ──────────────────────────────────────────────────────

from app.modules.benchmark.versions import Edition, release_numbers  # noqa: E402

EDITIONS = (
    Edition("7.0", "CIS Redis 7.0 Benchmark v1.0.0", major=7, minor=0),
    Edition("7.2", "CIS Redis 7.2 Benchmark v1.0.0", major=7, minor=2),
    Edition("7.4", "CIS Redis 7.4 Benchmark v1.0.0", major=7, minor=4),
)


def release_of(dump: str) -> tuple:
    m = re.search(r"redis_version:(\S+)", section(dump, "REDIS_VERSION"))
    return release_numbers(m.group(1)) if m else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "REDIS_VERSION")
    if raw.startswith(("NO_REDIS", "CMD_ERROR", "SSH_ERROR")):
        raise ValueError("The redis-cli client did not answer on this host.")
    if "redis_version" not in raw:
        raise ValueError(f"Redis could not be queried: {(raw or '').splitlines()[0][:200] if raw else 'no output'}")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    m = re.search(r"redis_version:(\S+)", section(dump, "REDIS_VERSION"))
    return f"Redis {m.group(1) if m else 'unknown'}"
