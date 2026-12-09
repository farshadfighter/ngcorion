"""
Redis remediation.

Settings are changed with CONFIG SET and kept with CONFIG REWRITE, so the
change is live at once and survives a restart. Each fix is verified by reading
the setting back and printing PASS or FAIL - the hardening service counts only
a fix that printed PASS.

Fixes that cannot be made live (rename-command, TLS, ACL users, replication
credentials) or that would cut off the account running the fix (the password)
are manual, with the exact change written out.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.param(ParamMeta(
    name="REDIS_BIND", input_type="text", label="Listen addresses",
    description="Space-separated addresses Redis listens on. 127.0.0.1 keeps it local; add the "
                "application host's private address when clients connect remotely.",
    required=True, default="127.0.0.1", validation=r"[0-9a-fA-F:.]+( [0-9a-fA-F:.]+)*",
    placeholder="127.0.0.1"))
TEMPLATES.param(ParamMeta(
    name="REDIS_MAXMEMORY", input_type="text", label="Memory limit",
    description="The most memory Redis may use, with a unit: 512mb, 2gb. Leave headroom for the "
                "host's other services.",
    required=True, default="1gb", validation=r"[1-9][0-9]{0,5}[kKmMgG][bB]?", placeholder="1gb"))
TEMPLATES.param(ParamMeta(
    name="REDIS_PASSWORD", input_type="text", label="New password",
    description="The password requirepass will hold. Every client must be updated with it; the "
                "audit and later runs use the password from the connection form.",
    required=True, validation=r"[A-Za-z0-9._~!@#%^+=:*-]{16,128}", placeholder="a-32-character-passphrase-goes-here"))


def _set(sec: str, name: str, value: str, description: str, warning: str = None,
         params=()) -> None:
    """CONFIG SET, kept with CONFIG REWRITE, verified with a PASS/FAIL check."""
    TEMPLATES.add(HardeningTemplate(
        check_id=f"REDIS-{sec}",
        description=description,
        statements=[f"REDIS:CONFIG SET {name} {value}", "REDIS:CONFIG REWRITE"],
        verify_statements=[f"REDIS_CHECK:{name}={value}"],
        parameters=list(params),
        warning=warning or ("CONFIG REWRITE fails when the server was started without a configuration "
                            "file; start it with one so the change survives a restart."),
    ))


# ── settings that apply live ─────────────────────────────────────────────

_set("2.1", "protected-mode", "yes", "Turn protected mode on.")
_set("2.2", "bind", "{REDIS_BIND}", "Bind Redis to the addresses its clients use, not every interface.",
     params=["REDIS_BIND"],
     warning="A wrong address makes Redis unreachable to its clients; check the application's "
             "connection string first.")
_set("2.5", "unixsocketperm", "700", "Keep the unix socket private to the Redis account.")
_set("4.2", "enable-debug-command", "no", "Disable the DEBUG command.")
_set("4.3", "enable-module-command", "no", "Disable loading modules through the command.")
_set("5.1", "loglevel", "notice", "Log at notice so security events are recorded.")
_set("5.4", "maxmemory", "{REDIS_MAXMEMORY}", "Cap Redis memory so it cannot exhaust the host.",
     params=["REDIS_MAXMEMORY"])

TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-3.1",
    description="Require a password for every client.",
    statements=["REDIS:CONFIG SET requirepass {REDIS_PASSWORD}", "REDIS:CONFIG REWRITE"],
    verify_statements=["REDIS_CHECK:requirepass={REDIS_PASSWORD}"],
    parameters=["REDIS_PASSWORD"],
    warning="Every client must be given the new password at once; the audit's connection form "
            "must use it too, or later runs are rejected.",
))

# ── file permissions ─────────────────────────────────────────────────────

_CONF_FIND = ("F=$(ps -o args= -C redis-server 2>/dev/null | tr ' ' '\\n' | "
              "grep -m1 -E '^/.*\\.conf$'); [ -n \"$F\" ] || F=/etc/redis/redis.conf; ")
_DIR_FIND = ("D=$(grep -m1 -E '^[[:space:]]*dir[[:space:]]+' /etc/redis/redis.conf 2>/dev/null | "
             "awk '{print $2}'); [ -n \"$D\" ] || D=/var/lib/redis; ")

TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-6.1",
    description="Make the configuration file readable only by the Redis account.",
    statements=[_CONF_FIND + "chmod 640 \"$F\""],
    verify_statements=[_CONF_FIND + "[ \"$(stat -c %a \"$F\")\" -le 640 ] && echo PASS || echo FAIL"],
))
TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-6.2",
    description="Make the data directory inaccessible to other accounts.",
    statements=[_DIR_FIND + "chmod 750 \"$D\""],
    verify_statements=[_DIR_FIND + "[ \"$(stat -c %a \"$D\")\" -le 750 ] && echo PASS || echo FAIL"],
))

# ── deliberate manual entries ────────────────────────────────────────────

TEMPLATES.manual("REDIS-1.1", "Upgrade to a supported Redis release (7.0 or newer); older releases "
                              "no longer receive security fixes.")
TEMPLATES.manual("REDIS-1.2", "Run redis-server as an unprivileged account, not root.")
TEMPLATES.manual("REDIS-1.3", "Run Redis under a dedicated account so a compromise is bounded by "
                              "that account's files.")
TEMPLATES.manual("REDIS-2.3", "Firewall the Redis port to the application hosts only.")
TEMPLATES.manual("REDIS-2.4", "Set unixsocket /run/redis/redis.sock and unixsocketperm 700 so local "
                              "clients need no TCP listener.")
TEMPLATES.manual("REDIS-2.6", "Set tls-port, tls-cert-file, tls-key-file and tls-ca-cert-file, then "
                              "restart Redis. Test with redis-cli --tls before closing the plain port.")
TEMPLATES.manual("REDIS-3.2", "Set masterauth (or an ACL replica user) in the configuration file so a "
                              "replica accepts data only from its master.")
TEMPLATES.manual("REDIS-3.3", "In the ACL file, give the default user a password or disable it: "
                              "'user default off'.")
TEMPLATES.manual("REDIS-3.4", "Replace '~* &* +@all' in each ACL user with the key patterns and "
                              "commands that user needs.")
TEMPLATES.manual("REDIS-4.1", "In the configuration file, rename FLUSHALL, FLUSHDB, CONFIG, DEBUG, "
                              "MODULE, SHUTDOWN and KEYS to an empty string, then restart Redis. "
                              "rename-command cannot be changed at run time.")
TEMPLATES.manual("REDIS-4.4", "Grant SCAN instead of KEYS; KEYS blocks the server on a large keyspace.")
TEMPLATES.manual("REDIS-5.2", "Set logfile (or run under systemd and read the journal).")
TEMPLATES.manual("REDIS-5.3", "Decide persistence on purpose: appendonly yes for durability, or no "
                              "save for a pure cache.")
TEMPLATES.manual("REDIS-6.3", "chmod 600 the ACL file named by aclfile; it holds the users' password "
                              "hashes.")

# ── settings and account protections the expanded rule set judges ────────

_set("2.7", "tls-auth-clients", "yes", "Require a client certificate for every TLS connection.")
_set("2.8", "tls-protocols", '"TLSv1.2 TLSv1.3"', "Accept only TLS 1.2 and 1.3.",
     warning="Older clients that speak only TLS 1.0/1.1 are refused.")
_set("4.6", "enable-protected-configs", "no", "Refuse run-time changes to the protected settings.")
_set("5.5", "slowlog-log-slower-than", "10000", "Record commands slower than 10 ms.")
_set("5.6", "latency-monitor-threshold", "100", "Record latency spikes above 100 ms.")
_set("5.7", "syslog-enabled", "yes", "Send the log to syslog.")
_set("7.2", "replica-read-only", "yes", "Keep a replica read-only.")
_set("7.4", "cluster-enabled", "no", "Leave cluster mode off on a standalone instance.",
     warning="A clustered deployment must keep this on; check how the instance is deployed first.")
_set("7.7", "sanitize-dump-payload", "yes", "Check an RDB payload before loading it.")

TEMPLATES.manual("REDIS-2.9", "Set tls-cert-file, tls-key-file and tls-ca-cert-file, then restart "
                              "Redis.")
TEMPLATES.manual("REDIS-4.5", "Remove loadmodule from the configuration unless the module is required "
                              "and reviewed.")
TEMPLATES.manual("REDIS-4.7", "Set busy-reply-threshold 5000 (or lua-time-limit) so a runaway script "
                              "is stopped.")
TEMPLATES.manual("REDIS-6.4", "Set umask 007 (or 027) for the redis account.")
TEMPLATES.manual("REDIS-6.5", "Set the redis account's shell to /usr/sbin/nologin.")
TEMPLATES.manual("REDIS-7.3", "Set min-replicas-to-write 1 and min-replicas-max-lag 10.")
TEMPLATES.manual("REDIS-7.5", "Set maxclients to a number the host can serve.")
TEMPLATES.manual("REDIS-7.6", "Set client-output-buffer-limit for normal, replica and pubsub clients.")
