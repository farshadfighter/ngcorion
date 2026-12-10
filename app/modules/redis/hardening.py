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
from app.modules.redis import configfile

TEMPLATES = TemplateSet()

# The configuration file the running server was started with; writing to a
# guessed path would leave the fix in a file nothing reads.
_CONF = configfile.DISCOVER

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
    name="REDIS_PASSWORD", input_type="password", label="New password",
    description="The password requirepass will hold. Every client must be updated with it; the "
                "audit and later runs use the password from the connection form.",
    required=True, validation=r"[A-Za-z0-9._~!@#%^+=:*-]{16,128}", placeholder="a-32-character-passphrase-goes-here"))
TEMPLATES.param(ParamMeta(
    name="REDIS_MASTER_PASSWORD", input_type="password", label="Replication password",
    description="The password a replica presents to its master (masterauth). Only a replica needs "
                "it; give it the same value the master holds.",
    required=True, validation=r"[A-Za-z0-9._~!@#%^+=:*-]{16,128}",
    placeholder="a-32-character-passphrase-goes-here"))
TEMPLATES.param(ParamMeta(
    name="REDIS_MAXCLIENTS", input_type="text", label="Client limit",
    description="The most clients Redis accepts at once. Leave room for the application's pool plus "
                "monitoring, and below the host's file-descriptor limit.",
    required=True, default="10000", validation=r"[1-9][0-9]{2,6}", placeholder="10000"))
TEMPLATES.param(ParamMeta(
    name="REDIS_MIN_REPLICAS", input_type="select", label="Replicas required for writes",
    description="How many healthy replicas a master must see before it accepts a write. 1 is the "
                "benchmark's intent; a standalone master with no replica must use 0 or it stops "
                "taking writes.",
    required=True, default="1", options=["0", "1", "2"]))
TEMPLATES.param(ParamMeta(
    name="REDIS_TLS_PORT", input_type="text", label="TLS port",
    description="The port clients connect to over TLS. It must differ from the plain port; the "
                "plain port is closed once every client speaks TLS.",
    required=True, validation=r"[1-9][0-9]{0,4}", placeholder="6380"))
for _name, _label, _example in (
        ("REDIS_TLS_CERT", "TLS certificate", "/etc/redis/tls/redis.crt"),
        ("REDIS_TLS_KEY", "TLS private key", "/etc/redis/tls/redis.key"),
        ("REDIS_TLS_CA", "CA certificate", "/etc/redis/tls/ca.crt")):
    TEMPLATES.param(ParamMeta(
        name=_name, input_type="text", label=_label,
        description="The file the server loads at start-up. It must exist and be readable by the "
                    "redis account before the restart, or the server will not start.",
        required=True, validation=r"/[A-Za-z0-9_./-]{1,255}", placeholder=_example))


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
TEMPLATES.manual("REDIS-1.3", "Run Redis under a dedicated account so a compromise is bounded by "
                              "that account's files.")
TEMPLATES.manual("REDIS-2.3", "Firewall the Redis port to the application hosts only.")
TEMPLATES.manual("REDIS-2.4", "Set unixsocket /run/redis/redis.sock and unixsocketperm 700 so local "
                              "clients need no TCP listener.")
TEMPLATES.manual("REDIS-4.4", "Grant SCAN instead of KEYS; KEYS blocks the server on a large keyspace.")
TEMPLATES.manual("REDIS-5.2", "Set logfile (or run under systemd and read the journal).")
TEMPLATES.manual("REDIS-5.3", "Decide persistence on purpose: appendonly yes for durability, or no "
                              "save for a pure cache.")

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

# ── settings that are only reachable through a live command ──────────────

_set("3.2", "masterauth", "{REDIS_MASTER_PASSWORD}", "Give a replica the password its master requires.",
     params=["REDIS_MASTER_PASSWORD"],
     warning="The value must match the master's; a wrong one leaves the replica unable to sync.")
_set("4.7", "busy-reply-threshold", "5000", "Stop a script that blocks the server for five seconds.")
_set("7.5", "maxclients", "{REDIS_MAXCLIENTS}", "Cap the number of clients so a connection flood "
     "cannot exhaust the server.", params=["REDIS_MAXCLIENTS"],
     warning="A limit below the application's pool size makes clients wait or be refused.")
_set("7.6", "client-output-buffer-limit",
     '"normal 0 0 0 slave 268435456 67108864 60 pubsub 33554432 8388608 60"',
     "Bound what one slow client can make the server buffer.")

# Replication safety takes two settings, so it is written out rather than going
# through _set, which takes one.
TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-7.3",
    description="Make a master stop taking writes when it has lost its replicas.",
    statements=["REDIS:CONFIG SET min-replicas-to-write {REDIS_MIN_REPLICAS}",
                "REDIS:CONFIG SET min-replicas-max-lag 10",
                "REDIS:CONFIG REWRITE"],
    verify_statements=["REDIS_CHECK:min-replicas-to-write={REDIS_MIN_REPLICAS}"],
    parameters=["REDIS_MIN_REPLICAS"],
    warning="A master with no healthy replica stops accepting writes once this is 1 or more. "
            "A standalone instance must keep it at 0.",
))

# ── ACL users ────────────────────────────────────────────────────────────

for _name, _label, _description, _example, _pattern in (
        ("ACL_USER", "ACL user", "The ACL user the finding names.", "app", r"[A-Za-z0-9_.-]{1,64}"),
        ("ACL_KEY_PATTERN", "Key pattern",
         "The keys this user is allowed to touch; everything else is refused.", "app:*",
         r"[A-Za-z0-9_.:*?-]{1,200}")):
    TEMPLATES.param(ParamMeta(
        name=_name, input_type="text", label=_label, description=_description,
        required=True, validation=_pattern, placeholder=_example))

TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-3.4",
    description="Give an ACL user its own key pattern instead of every key",
    statements=["REDIS:ACL SETUSER {ACL_USER} resetkeys ~{ACL_KEY_PATTERN}"],
    verify_statements=["REDIS:ACL GETUSER {ACL_USER}"],
    verify_absent="~*",
    parameters=["ACL_USER", "ACL_KEY_PATTERN"],
    warning="The user loses every key outside the pattern named here, so a client that reads or writes "
            "another key starts failing. The change is live in memory; it survives a restart only when "
            "the server reads an ACL file and 'ACL SAVE' is run against it.",
))

# ── the default user's password ──────────────────────────────────────────

# Setting requirepass is what makes the default user stop being `nopass`, so the
# same fix satisfies 3.1 and 3.3; the verification differs because 3.3 is judged
# from ACL LIST, not from CONFIG GET.
TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-3.3",
    description="Require a password for the default user in the ACL.",
    statements=["REDIS:CONFIG SET requirepass {REDIS_PASSWORD}", "REDIS:CONFIG REWRITE"],
    verify_statements=["REDIS_ACLCHECK:default"],
    parameters=["REDIS_PASSWORD"],
    warning="Every client must be given the new password at once; the audit's connection form "
            "must use it too, or later runs are rejected.",
))

# ── start-up settings: written to the file, applied by the next restart ───

def _startup(check_id, description, statements, verify, warning, params=()):
    """A change that only takes effect when the server starts again.

    It is verified by reading the file back, so a fix that is written and not yet
    applied is reported PASS with a restart pending rather than FAIL.
    """
    TEMPLATES.add(HardeningTemplate(
        check_id=f"REDIS-{check_id}",
        description=description,
        statements=statements,
        verify_statements=verify,
        parameters=list(params),
        requires_restart=True,
        warning=warning,
    ))


_startup(
    "2.6", "Serve clients over TLS.",
    [configfile.set_directive(_CONF, "tls-port", "{REDIS_TLS_PORT}"),
     configfile.set_directive(_CONF, "tls-cert-file", "{REDIS_TLS_CERT}"),
     configfile.set_directive(_CONF, "tls-key-file", "{REDIS_TLS_KEY}"),
     configfile.set_directive(_CONF, "tls-ca-cert-file", "{REDIS_TLS_CA}")],
    [configfile.check_directive(_CONF, "tls-port", "{REDIS_TLS_PORT}")],
    "The server refuses to start if a listed TLS file is missing or unreadable, so check the three "
    "paths before the restart. Test with redis-cli --tls before closing the plain port.",
    params=["REDIS_TLS_PORT", "REDIS_TLS_CERT", "REDIS_TLS_KEY", "REDIS_TLS_CA"])

_startup(
    "2.9", "Load the TLS certificate files.",
    [configfile.set_directive(_CONF, "tls-cert-file", "{REDIS_TLS_CERT}"),
     configfile.set_directive(_CONF, "tls-key-file", "{REDIS_TLS_KEY}"),
     configfile.set_directive(_CONF, "tls-ca-cert-file", "{REDIS_TLS_CA}")],
    [configfile.check_directive(_CONF, "tls-cert-file", "{REDIS_TLS_CERT}")],
    "The server refuses to start if a listed TLS file is missing or unreadable.",
    params=["REDIS_TLS_CERT", "REDIS_TLS_KEY", "REDIS_TLS_CA"])

# CONFIG is deliberately left alone: renaming it would stop this product and the
# audit itself from reading the live configuration, and enable-protected-configs
# no (4.6) already covers the run-time risk it poses.
_DISABLED_COMMANDS = ("FLUSHALL", "FLUSHDB", "DEBUG", "MODULE", "SHUTDOWN", "KEYS")
_startup(
    "4.1", "Disable the commands that can wipe or block the instance.",
    [configfile.set_subdirective(_CONF, "rename-command", cmd, '""') for cmd in _DISABLED_COMMANDS],
    [configfile.count_directives(_CONF, "rename-command", len(_DISABLED_COMMANDS))],
    "A client that calls one of these commands gets an error after the restart; KEYS is the one "
    "applications still use, so check for it first. CONFIG is left enabled so this product can "
    "still read the configuration.")

_startup(
    "4.5", "Load no module into the server.",
    [configfile.remove_directive(_CONF, "loadmodule")],
    [configfile.absent_directive(_CONF, "loadmodule")],
    "A module the deployment needs stops loading after the restart.")

# ── file and account protections ─────────────────────────────────────────

_ACLFILE = (
    _CONF_FIND
    + "A=$(sed -n -E 's/^[[:space:]]*aclfile[[:space:]]+//Ip' \"$F\" 2>/dev/null | tail -1); "
      "[ -n \"$A\" ] || A=/etc/redis/users.acl; "
)
TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-6.3",
    description="Make the ACL file readable only by the Redis account.",
    statements=[_ACLFILE + "chmod 600 \"$A\""],
    verify_statements=[_ACLFILE + "[ \"$(stat -c %a \"$A\" 2>/dev/null)\" -le 600 ] "
                                  "&& echo PASS || echo FAIL"],
))

# systemd's UMask is what the server process actually runs with; the account's
# shell umask alone does not bound the dump files it writes.
_UNIT = ("U=$(systemctl list-unit-files --type=service 2>/dev/null | awk '{print $1}' | "
         "grep -m1 -E '^redis(-server)?\\.service$'); [ -n \"$U\" ] || U=redis-server.service; ")
TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-6.4",
    description="Make the Redis service create files with a restrictive umask.",
    statements=[_UNIT + "D=/etc/systemd/system/$U.d; mkdir -p \"$D\"; "
                        "printf '[Service]\\nUMask=0027\\n' > \"$D/10-umask.conf\"; "
                        "systemctl daemon-reload"],
    verify_statements=[_UNIT + "V=$(systemctl show -p UMask --value \"$U\" 2>/dev/null); "
                               "case \"$V\" in 0027|027|0077|077|00277) echo PASS;; "
                               "*) echo FAIL;; esac"],
    requires_restart=True,
    warning="The new mask applies to files the service creates after it restarts.",
))
TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-6.5",
    description="Give the Redis account no login shell.",
    statements=["usermod -s /usr/sbin/nologin redis"],
    verify_statements=["S=$(getent passwd redis | cut -d: -f7); "
                       "case \"$S\" in */nologin|*/false) echo PASS;; *) echo FAIL;; esac"],
    warning="Anyone who logged in as redis with a shell keeps the session until it ends.",
))

# ── the service account ──────────────────────────────────────────────────

TEMPLATES.add(HardeningTemplate(
    check_id="REDIS-1.2",
    description="Run the Redis service as the unprivileged redis account.",
    statements=[_UNIT + "D=/etc/systemd/system/$U.d; mkdir -p \"$D\"; "
                        "printf '[Service]\\nUser=redis\\nGroup=redis\\n' > \"$D/10-user.conf\"; "
                        "systemctl daemon-reload; "
                        "chown -R redis:redis /var/lib/redis 2>/dev/null || true"],
    verify_statements=[_UNIT + "V=$(systemctl show -p User --value \"$U\" 2>/dev/null); "
                               "[ \"$V\" = redis ] && echo PASS || echo FAIL"],
    requires_restart=True,
    warning="After the restart the data directory and the configuration file must be readable by "
            "the redis account, or the service will not start. Check the paths before restarting.",
))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "REDIS-1.1":
        "the release the server runs: an upgrade, not a setting",
}
