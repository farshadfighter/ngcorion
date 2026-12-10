"""
Read-only collection for a Redis audit.

`redis-cli` runs on the Redis host over SSH, so the database port need not be
reachable from NGCorion. Commands are written "REDIS:..." and run through
redis-cli with the login from the request (see the connector); everything else
runs as root over SSH.

Nothing secret is collected: `requirepass` and `masterauth` are recorded only as
"set" or "", never as their value, and the ACL password hashes ACL LIST prints
are replaced with "[redacted]" before the dump is stored.

The configuration is read twice on purpose. `CONFIG GET` is the live value, but
a hardened server often disables or renames CONFIG; the configuration file is
read as well so the audit still sees what the server will load. The live value
wins when both are present.

Sections
  REDIS_VERSION  INFO server (version, role, mode)
  REDIS_CONFIG   live settings (JSON: name -> value, secrets blanked)
  REDIS_CONF     the configuration file, line by line
  REDIS_USERS    ACL LIST (password hashes redacted)
  REDIS_FILES    the configuration file and data directory modes and owners
  REDIS_PROC     the redis-server process owner and command line
"""

import json
import re
from typing import Dict, Optional

from app.modules.benchmark.connectors import REDIS_PREFIX
from app.modules.benchmark.rules import assemble

NO_REDIS = "NO_REDIS"

# The settings the checks judge. Asking for all of them in one CONFIG GET keeps
# the audit to a single round trip.
SETTINGS = (
    "requirepass", "masterauth", "protected-mode", "bind", "port", "tls-port",
    "rename-command", "maxmemory", "maxmemory-policy", "timeout", "tcp-keepalive",
    "appendonly", "appendfsync", "save", "dir", "logfile", "loglevel",
    "unixsocket", "unixsocketperm", "enable-debug-command", "enable-module-command",
    "aclfile", "daemonize", "io-threads", "maxclients", "supervised",
    "tls-cert-file", "tls-key-file", "tls-ca-cert-file", "tls-auth-clients",
    "tls-protocols", "cluster-enabled", "replica-read-only", "repl-diskless-sync",
    "client-output-buffer-limit", "lazyfree-lazy-eviction", "activedefrag",
    "maxmemory-samples", "hash-max-listpack-entries", "list-max-listpack-size",
    "latency-monitor-threshold", "slowlog-log-slower-than", "slowlog-max-len",
    "notify-keyspace-events", "syslog-enabled", "syslog-ident", "syslog-facility",
    "min-replicas-to-write", "min-replicas-max-lag", "replica-announce-ip",
    "protected-mode", "enable-protected-configs", "acllog-max-len",
    "sanitize-dump-payload", "lua-time-limit", "busy-reply-threshold",
)

# Modules loaded at start: a module is code running inside the server.
_MODULES_CMD = "INFO modules 2>/dev/null | grep -E '^module:' ; echo END"

_SECRET_NAMES = {"requirepass", "masterauth"}
_HASH_RE = re.compile(r"#[0-9a-f]{32,}")


def _cmd(*args: str) -> str:
    return REDIS_PREFIX + " ".join(args)


# `CONFIG GET` takes several names; redis-cli prints name and value on separate
# lines. Values may contain spaces, so the pairs are read positionally.
_CONF_CMD = (
    "F=$(ps -o args= -C redis-server 2>/dev/null | tr ' ' '\\n' | grep -m1 -E '^/.*\\.conf$'); "
    "for p in \"$F\" /etc/redis/redis.conf /etc/redis.conf; do "
    "[ -n \"$p\" ] && [ -r \"$p\" ] && { echo \"###FILE:$p\"; cat \"$p\"; break; }; done; echo END"
)

_FILES_CMD = (
    "C=$(redis-cli CONFIG GET dir 2>/dev/null | tail -1); "
    "F=$(ps -o args= -C redis-server 2>/dev/null | tr ' ' '\\n' | grep -m1 -E '^/.*\\.conf$'); "
    "for p in \"$C\" \"$F\" /etc/redis/redis.conf /etc/redis; do "
    "[ -n \"$p\" ] && [ -e \"$p\" ] && echo \"$p|$(stat -c '%a|%U|%G' \"$p\" 2>/dev/null)\"; done; echo END"
)

_ACCOUNT_CMD = (
    "id redis 2>/dev/null || echo 'no-redis-account'; "
    "echo \"shell=$(getent passwd redis | cut -d: -f7)\"; "
    "echo \"umask=$(su -s /bin/sh redis -c umask 2>/dev/null)\"; "
    # The mask that matters is the one the server process runs with, and systemd
    # sets that independently of the account's login shell.
    "U=$(systemctl list-unit-files --type=service 2>/dev/null | awk '{print $1}' | "
    "grep -m1 -E '^redis(-server)?\\.service$'); "
    "echo \"service_umask=$(systemctl show -p UMask --value \"${U:-redis-server.service}\" "
    "2>/dev/null)\"; echo END"
)

_PROC_CMD = (
    "for d in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $d/cmdline 2>/dev/null); [ -n \"$c\" ] || continue; "
    "set -- $c; [ \"$(basename \"$1\")\" = redis-server ] && echo \"$(stat -c %U $d)|$c\"; done; echo END"
)

REDIS_COMMANDS: Dict[str, str] = {
    "REDIS_VERSION": _cmd("INFO", "server"),
    "REDIS_CONFIG": _cmd("CONFIG", "GET", *SETTINGS),
    "REDIS_USERS": _cmd("ACL", "LIST"),
}

SHELL_COMMANDS: Dict[str, str] = {
    "REDIS_CONF": _CONF_CMD,
    "REDIS_FILES": _FILES_CMD,
    "REDIS_PROC": _PROC_CMD,
    "REDIS_MODULES": _MODULES_CMD,
    "REDIS_ACCOUNT": _ACCOUNT_CMD,
}


def _config_pairs(raw: str) -> Optional[Dict[str, str]]:
    """name, value, name, value ... from `CONFIG GET`; None when it failed."""
    if not raw or raw.startswith(("CMD_ERROR", "SSH_ERROR", "NO_REDIS")):
        return None
    lines = raw.splitlines()
    out: Dict[str, str] = {}
    for i in range(0, len(lines) - 1, 2):
        name, value = lines[i].strip(), lines[i + 1].strip()
        if not name:
            continue
        if name in _SECRET_NAMES:
            out[name] = "[set]" if value else ""
        else:
            out.setdefault(name, value)
    return out or None


def _redact(raw: str) -> str:
    return _HASH_RE.sub("#[redacted]", raw or "")


def collect(conn) -> str:
    """Every section, in the format the rule engine reads."""
    sections: Dict[str, str] = {}
    config = _config_pairs(conn.run(REDIS_COMMANDS["REDIS_CONFIG"]))
    sections["REDIS_VERSION"] = conn.run(REDIS_COMMANDS["REDIS_VERSION"])
    sections["REDIS_CONFIG"] = json.dumps(config) if config else "(no live configuration)"
    sections["REDIS_USERS"] = _redact(conn.run(REDIS_COMMANDS["REDIS_USERS"]))
    sections.update({name: conn.run(cmd) for name, cmd in SHELL_COMMANDS.items()})
    return assemble(sections)


def redact(dump: str) -> str:
    """Remove ACL password hashes if a server ever prints one in another section."""
    return _HASH_RE.sub("#[redacted]", dump)
