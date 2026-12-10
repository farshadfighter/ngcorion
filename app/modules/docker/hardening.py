"""
Docker host remediation.

Three kinds of automated fix:
- audit rules for the Docker files (1.1.x): written to
  /etc/audit/rules.d/docker.rules and loaded with auditctl;
- daemon settings (2.x): merged into /etc/docker/daemon.json with python3,
  checked with `dockerd --validate` before the file is replaced, refused when
  the same option is given on the dockerd command line (Docker would not
  start with it in both places). The first change keeps the original file as
  daemon.json.ngcorion-orig. Most settings take effect when Docker restarts,
  which is left to the operator because it stops running containers unless
  live-restore is on; live-restore itself is applied with a reload;
- ownership and modes of the daemon's files (3.x): only permission bits the
  benchmark disallows are removed, so a stricter file stays as it is.

Container runtime findings (section 5) and image findings (section 4) need
the containers recreated or the images rebuilt; they come with guidance only.
"""

import json
from typing import Dict, Iterable, Optional

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from . import rules as R
from .collect import DOCKERD_PS, SHELL_PATHS, _tls_paths

TEMPLATES = TemplateSet()
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="DOCKER_TLS_CA", input_type="text", label="CA certificate",
    description="The CA that signed the daemon's certificate, as a path on the Docker host.",
    placeholder="/etc/docker/tls/ca.pem", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="DOCKER_TLS_CERT", input_type="text", label="Daemon certificate",
    description="The certificate the daemon presents to clients, as a path on the Docker host.",
    placeholder="/etc/docker/tls/server-cert.pem", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="DOCKER_TLS_KEY", input_type="text", label="Daemon key",
    description="The private key of the daemon certificate, readable only by root, as a path on the host.",
    placeholder="/etc/docker/tls/server-key.pem", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_ADDRESS", input_type="text", label="Remote log server",
    description="Where the daemon sends container logs, as scheme://host:port.",
    placeholder="tcp://10.0.0.20:514",
    validation=r"(?:udp|tcp|tcp\+udp)://[A-Za-z0-9._-]{1,64}:\d{1,5}"))
# 2.9: the default nofile limit every container inherits. The workload decides
# the number, so neither value has a default - the product does not guess it.
TEMPLATES.param(ParamMeta(
    name="DOCKER_NOFILE_SOFT", input_type="number", label="Soft open-file limit",
    description="The nofile soft limit containers inherit when they set none of their own.",
    min_value=1024, max_value=1048576))
TEMPLATES.param(ParamMeta(
    name="DOCKER_NOFILE_HARD", input_type="number", label="Hard open-file limit",
    description="The nofile hard limit containers inherit. It must not be below the soft limit.",
    min_value=1024, max_value=1048576))

RESTART = ("Takes effect when the Docker daemon restarts (systemctl restart docker); running containers stop "
           "then unless live-restore is enabled.")


def _add(sec, description, statements, verify, warning=None, confirm=False, restart=False, params=()):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"DKR-{sec}", description=description, statements=statements, verify_statements=verify,
        parameters=list(params) + (["CONFIRM"] if confirm else []), warning=warning, requires_restart=restart))


# 1.1.x audit rules ──────────────────────────────────────────────────────

_WATCHED = "auditctl -l 2>/dev/null | grep -qE -- \"(-w |path=|dir=)$p/?( |$)\""

for _sec, _tag, _label in R.AUDITED:
    _p = SHELL_PATHS[_tag]
    _add(_sec, f"Audit {_label} (auditd watch, key docker)", [
        "command -v auditctl >/dev/null 2>&1 || { echo 'auditd is not installed: install the auditd package, "
        "then run this fix again' >&2; exit 1; }; "
        f"p={_p}; if [ -z \"$p\" ] || [ ! -e \"$p\" ]; then echo \"nothing to audit: $p is not present\"; exit 0; fi; "
        "f=/etc/audit/rules.d/docker.rules; mkdir -p /etc/audit/rules.d; touch $f; chmod 640 $f; "
        "grep -qxF -- \"-w $p -k docker\" $f || echo \"-w $p -k docker\" >> $f; "
        f"{_WATCHED} || auditctl -w \"$p\" -k docker"
    ], [
        f"p={_p}; if [ -z \"$p\" ] || [ ! -e \"$p\" ]; then echo PASS; elif {_WATCHED}; then echo PASS; else echo FAIL; fi"
    ])


# 2.x daemon.json ────────────────────────────────────────────────────────

DAEMON_JSON = "/etc/docker/daemon.json"
NEW = DAEMON_JSON + ".ngcorion-new"


def daemon_json_edit(updates: Optional[Dict] = None, remove: Iterable[str] = (), flags: Iterable[str] = (),
                     extra: str = "") -> str:
    """One shell statement that merges `updates` into daemon.json and drops `remove`.

    `extra` is Python run against the parsed file `d` before it is written: the
    settings that are an entry inside a list (a storage option, a ulimit) cannot be
    expressed as a top-level update or removal.
    """
    py = (
        "import json, os\n"
        f"p = {DAEMON_JSON!r}\n"
        "d = json.load(open(p)) if os.path.exists(p) and os.path.getsize(p) else {}\n"
        f"d.update(json.loads({json.dumps(updates or {})!r}))\n"
        f"for k in {list(remove)!r}:\n"
        "    d.pop(k, None)\n"
        + (extra + "\n" if extra else "") +
        f"json.dump(d, open({NEW!r}, 'w'), indent=2)\n"
    )
    conflicts = "".join(
        f"{DOCKERD_PS} | grep -qE -- '--{f}([= ]|$)' && {{ echo '--{f} is set on the dockerd command line; "
        f"change it in the service unit instead' >&2; exit 1; }}; " for f in flags)
    return (
        "command -v python3 >/dev/null 2>&1 || { echo 'python3 is needed to edit daemon.json safely' >&2; exit 1; }; "
        + conflicts +
        f"mkdir -p /etc/docker; [ -f {DAEMON_JSON} ] && [ ! -e {DAEMON_JSON}.ngcorion-orig ] && "
        f"cp -p {DAEMON_JSON} {DAEMON_JSON}.ngcorion-orig; "
        f"python3 - <<'PY'\n{py}PY\n"
        "if dockerd --help 2>&1 | grep -q -- '--validate'; then "
        f"dockerd --validate --config-file {NEW} >/dev/null 2>&1 || {{ rm -f {NEW}; "
        "echo 'dockerd rejected the new configuration; daemon.json was not changed' >&2; exit 1; }; fi; "
        f"chown root:root {NEW}; chmod 644 {NEW}; mv {NEW} {DAEMON_JSON}"
    )


def daemon_json_check(expr: str) -> str:
    """Prints PASS when `expr` (Python, over the parsed file `d`) holds."""
    return (f"python3 -c \"import json, os; p = '{DAEMON_JSON}'; "
            f"d = json.load(open(p)) if os.path.exists(p) and os.path.getsize(p) else dict(); "
            f"print('PASS' if ({expr}) else 'FAIL')\"")


def _daemon(sec, description, updates=None, remove=(), flags=(), check="True", warning=None, confirm=False,
            restart=True, params=(), extra="", guard=""):
    statement = ("{ " + guard + "; } || exit 1; " if guard else "") + daemon_json_edit(updates, remove, flags, extra)
    _add(sec, description, [statement], [daemon_json_check(check)],
         warning=" ".join(x for x in (warning, RESTART if restart else None) if x) or None,
         confirm=confirm, restart=restart, params=params)


_daemon("2.2", "Disable inter-container communication on the default bridge (icc: false)",
        {"icc": False}, flags=["icc"], check="d.get('icc') is False",
        warning="Containers on the default bridge can no longer reach each other unless linked or moved to a "
                "user-defined network. The default bridge picks the setting up only when Docker restarts with no "
                "container attached to it.", confirm=True)
_daemon("2.3", "Set the daemon log level to info", {"log-level": "info"}, remove=["debug"],
        flags=["log-level", "debug"], check="d.get('log-level') == 'info' and not d.get('debug')")
_daemon("2.4", "Let Docker manage iptables", remove=["iptables"], flags=["iptables"],
        check="d.get('iptables', True) is not False",
        warning="Docker adds its own iptables chains; published ports then bypass host firewall rules that "
                "are not in DOCKER-USER.", confirm=True)
_daemon("2.5", "Remove insecure registries", remove=["insecure-registries"], flags=["insecure-registry"],
        check="not d.get('insecure-registries')",
        warning="Pulls and pushes to registries without a trusted TLS certificate stop working.", confirm=True)
_daemon("2.10", "Enable user namespace remapping (userns-remap: default)", {"userns-remap": "default"},
        flags=["userns-remap"], check="bool(d.get('userns-remap'))",
        warning="Docker starts with a new, empty image and container store under the remapped root; existing "
                "containers and images are not visible until it is turned off again, and bind-mounted files "
                "need ownership changes. Host networking and --privileged no longer work.", confirm=True)
# 2.11 and 2.12 are both "the daemon must not carry an override nobody needed":
# the fix removes the setting rather than inventing one, and it refuses when the
# same value is given on the dockerd command line, because there the daemon reads
# it from the unit file and daemon.json would not win.
_daemon("2.11", "Drop a cgroup-parent override and let Docker use its default cgroup",
        remove=["cgroup-parent"], flags=["cgroup-parent"], check="not d.get('cgroup-parent')",
        warning="Containers no longer start under that cgroup; any host rule, quota or monitoring tied to "
                "the old cgroup path stops applying to them.")
_daemon("2.12", "Remove the dm.basesize storage option so the device-mapper base size is not overridden",
        flags=["storage-opt"], check="not [o for o in (d.get('storage-opts') if isinstance(d.get('storage-opts'), list) "
                                     "else [d.get('storage-opts')] if d.get('storage-opts') else []) if 'dm.basesize' in str(o)]",
        extra=("o = d.get('storage-opts')\n"
               "if isinstance(o, list):\n"
               "    d['storage-opts'] = [x for x in o if 'dm.basesize' not in str(x)]\n"
               "    if not d['storage-opts']:\n"
               "        d.pop('storage-opts')\n"
               "elif isinstance(o, str) and 'dm.basesize' in o:\n"
               "    d.pop('storage-opts')"),
        warning="Only meaningful with the devicemapper driver, which the benchmark tells the host to leave; "
                "on any other driver this removes a setting that had no effect.")
_daemon("2.9", "Give containers a default nofile limit instead of the daemon's unlimited default",
        flags=["default-ulimit"],
        check="isinstance(d.get('default-ulimits'), dict) and bool(d['default-ulimits'].get('nofile'))",
        # The numbers have to land in daemon.json as numbers: a quoted "65536" is
        # not a ulimit and dockerd refuses the file. So the dict is built here, not
        # passed through the JSON of `updates`, and the two values are compared
        # before anything is written.
        guard="[ {DOCKER_NOFILE_HARD} -ge {DOCKER_NOFILE_SOFT} ] || "
              "{ echo 'the hard limit must not be below the soft limit' >&2; false; }",
        extra=("u = d.get('default-ulimits')\n"
               "if not isinstance(u, dict):\n"
               "    u = {}\n"
               "    d['default-ulimits'] = u\n"
               "u['nofile'] = {'Name': 'nofile', 'Soft': int('{DOCKER_NOFILE_SOFT}'), "
               "'Hard': int('{DOCKER_NOFILE_HARD}')}"),
        warning="Every container that sets no limit of its own now inherits these. A limit below what a "
                "workload needs shows up as an error opening files under load, not at start-up.",
        params=["DOCKER_NOFILE_SOFT", "DOCKER_NOFILE_HARD"])
_daemon("2.15", "Block privilege escalation in containers by default (no-new-privileges)",
        {"no-new-privileges": True}, flags=["no-new-privileges"], check="d.get('no-new-privileges') is True",
        warning="setuid programs (sudo, su, ping on some images) stop gaining privileges inside containers.",
        confirm=True)
_daemon("2.17", "Disable the userland proxy", {"userland-proxy": False}, flags=["userland-proxy"],
        check="d.get('userland-proxy') is False",
        warning="Published ports are forwarded with iptables (hairpin NAT) instead of docker-proxy.")
_daemon("2.19", "Turn experimental features off", {"experimental": False}, flags=["experimental"],
        check="not d.get('experimental')")

# 2.8 only means something where the daemon has a TCP listener: a host that
# listens on the local socket alone already passes, and writing TLS settings for
# a listener that does not exist changes nothing. The fix says so instead of
# pretending to have fixed the host.
_add("2.8", "Require a client certificate on the daemon's TCP listener",
     ["ps -eo args 2>/dev/null | grep '[d]ockerd' | grep -qE -- '(-H|--host)[= ]tcp://' || "
      "{ echo 'the daemon listens on the local socket only: there is no TCP listener to secure' >&2; exit 0; }; "
      + daemon_json_edit({"tlsverify": True, "tlscacert": "{DOCKER_TLS_CA}",
                          "tlscert": "{DOCKER_TLS_CERT}", "tlskey": "{DOCKER_TLS_KEY}"},
                         flags=["tlsverify", "tlscacert", "tlscert", "tlskey"])],
     [daemon_json_check("d.get('tlsverify') is True and d.get('tlscacert') and d.get('tlscert') "
                        "and d.get('tlskey')")],
     warning="Every client that reaches the daemon over TCP must present a certificate signed by that CA, "
             "or it is refused: docker CLI, CI runners and orchestration tools all need theirs first.",
     confirm=True, params=["DOCKER_TLS_CA", "DOCKER_TLS_CERT", "DOCKER_TLS_KEY"])

# 2.14: the daemon sends container logs to the server the operator names. The
# driver changes on the next start, so a restart is part of the fix.
_daemon("2.14", "Send container logs to the remote server the operator names",
        {"log-driver": "syslog", "log-opts": {"syslog-address": "{SYSLOG_ADDRESS}"}},
        flags=["log-driver", "log-opts"],
        check="d.get('log-driver') == 'syslog' and (d.get('log-opts') or {}).get('syslog-address')",
        warning="Containers write their logs to the remote server instead of the local json-file; the lines "
                "already written locally are not sent. A server that does not answer delays container "
                "start-up and, with syslog, a full buffer drops lines.",
        confirm=True, params=["SYSLOG_ADDRESS"])

# live-restore is the one daemon option applied with a reload, so it is
# verified on what the daemon reports, not only on the file.
_add("2.16", "Enable live restore", [
    "[ \"$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)\" = active ] && "
    "{ echo 'live-restore cannot be used in swarm mode' >&2; exit 1; }; "
    + daemon_json_edit({"live-restore": True}, flags=["live-restore"])
    + "; systemctl reload docker 2>/dev/null || kill -HUP $(pidof dockerd)"
], [daemon_json_check("d.get('live-restore') is True"),
    "sleep 1; [ \"$(docker info --format '{{.LiveRestoreEnabled}}')\" = true ] && echo PASS || echo FAIL"])


# 3.x file ownership and modes ───────────────────────────────────────────

FILE_PATHS = {
    "docker_service": SHELL_PATHS["docker_service"],
    "docker_socket": SHELL_PATHS["docker_socket"],
    "etc_docker": "/etc/docker",
    "registry_cert": "$(find /etc/docker/certs.d -type f 2>/dev/null)",
    "tlscacert": f"$({_tls_paths('tlscacert')})",
    "tlscert": f"$({_tls_paths('tlscert')})",
    "tlskey": f"$({_tls_paths('tlskey')})",
    "docker_sock": "/var/run/docker.sock",
    "daemon_json": DAEMON_JSON,
    "default_docker": "/etc/default/docker",
    "sysconfig_docker": "/etc/sysconfig/docker",
    "containerd_sock": "/run/containerd/containerd.sock",
}
assert {tag for _s, tag, *_r in R.FILE_RULES} <= set(FILE_PATHS)

for _sec, _tag, _label, _owner, _group, _mode, _sev in R.FILE_RULES:
    _paths = FILE_PATHS[_tag]
    if _owner:
        _add(_sec, f"Set the {_label} ownership to {_owner}:{_group}",
             [f"for f in {_paths}; do [ -e \"$f\" ] && chown {_owner}:{_group} \"$f\"; done; true"],
             [f"r=PASS; for f in {_paths}; do [ -e \"$f\" ] || continue; "
              f"[ \"$(stat -c %U:%G \"$f\")\" = {_owner}:{_group} ] || r=FAIL; done; echo $r"])
    else:
        _add(_sec, f"Set the {_label} permissions to {_mode:o} or more restrictive",
             [f"for f in {_paths}; do [ -e \"$f\" ] || continue; m=$(stat -c %a \"$f\"); "
              f"chmod $(printf '%o' $(( 0$m & 0{_mode:o} ))) \"$f\"; done; true"],
             [f"r=PASS; for f in {_paths}; do [ -e \"$f\" ] || continue; m=$(stat -c %a \"$f\"); "
              f"[ $(( 0$m & ~0{_mode:o} & 07777 )) -eq 0 ] || r=FAIL; done; echo $r"])


# 5.1: a host that is in a swarm by accident (or that never needed one) is taken
# out of it. It is one command, but it is the operator's decision that the swarm is
# not needed - that is what the confirmation records.
_add("5.1", "Leave the swarm on a host that is not meant to be part of one",
     ["state=$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null); "
      "[ \"$state\" = active ] || { echo \"swarm mode is not active on this host (${state:-no answer}): "
      "nothing to do\"; exit 0; }; docker swarm leave --force"],
     ["[ \"$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null)\" = active ] && echo FAIL || echo PASS"],
     warning="The node leaves the swarm and every service that was scheduled on it stops being managed here; "
             "its containers keep running but are no longer part of the cluster. On the last manager this "
             "destroys the cluster's state, and the services cannot be recovered from it.",
     confirm=True)

# Guidance only ──────────────────────────────────────────────────────────

_GUIDANCE = {
    "1.1.1": "Move the Docker root directory to its own partition or logical volume (stop Docker, copy, mount, start).",
    "1.1.2": "Remove users who should not have root-equivalent access from the docker group (gpasswd -d <user> docker).",
    "1.2.1": "Harden the host OS with the CIS Linux benchmark (Linux audit on this host).",
    "1.2.2": "Upgrade Docker Engine to the current release.",
    "2.1": "Consider rootless mode (dockerd-rootless-setuptool.sh install).",
    "2.6": "Migrate from aufs to overlay2 (images must be pulled again).",
    "2.8": "Create a CA and server certificate and set tlsverify, tlscacert, tlscert and tlskey for the TCP listener.",
    "2.9": "Set default-ulimits in daemon.json to values the workloads need.",
    "2.11": "Keep cgroup-parent at its default unless a specific cgroup is required.",
    "2.12": "Do not set dm.basesize unless needed.",
    "2.13": "Install an authorization plugin (e.g. OPA) and list it in authorization-plugins.",
    "2.14": "Set log-driver and log-opts for the central log server (syslog-address, gelf-address, fluentd-address).",
    "2.18": "Write a seccomp profile for the workloads and set seccomp-profile in daemon.json.",
    "4.1": "Add a USER instruction to the Dockerfile and recreate the container.",
    "4.2": "Use base images from trusted registries only.",
    "4.3": "Remove packages the service does not need from the image.",
    "4.4": "Scan the images and rebuild them on patched base images.",
    "4.5": "Add a HEALTHCHECK instruction to each Dockerfile and rebuild.",
    "4.5CT": "Set DOCKER_CONTENT_TRUST=1 for the account that builds and pulls images, then sign the images "
             "(docker trust sign).",
    "4.6": "Combine the package index update with the install in one RUN instruction.",
    "4.7": "Remove setuid/setgid bits in the Dockerfile.",
    "4.8": "Replace ADD with COPY in the Dockerfiles.",
    "4.9": "Move secrets out of the Dockerfiles (BuildKit --secret, docker secrets).",
    "4.10": "Install packages only from GPG-verified repositories.",
    "4.11": "Validate the signatures of artifacts added to images.",
}
_RUNTIME = "Recreate the container with the setting described in the finding (docker run / compose file)."

# 7.5 is the one swarm setting that is a single command on the manager. The
# encryption key of the raft log is locked at rest; after this the swarm has to be
# unlocked with `docker swarm unlock` whenever the daemon starts, which is why the
# fix needs a confirmation and says what losing the key costs.
_add("7.5", "Lock the swarm's raft log at rest (auto-lock)",
     ["docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null | grep -q active || "
      "{ echo 'this host is not part of a swarm: nothing to lock' >&2; exit 0; }; "
      "docker swarm update --autolock=true"],
     ["if ! docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null | grep -q active; then echo PASS; "
      "elif [ \"$(docker info --format '{{.Swarm.AutoLockManagers}}' 2>/dev/null)\" = true ]; then echo PASS; "
      "else echo FAIL; fi"],
     warning="Every manager must be unlocked with `docker swarm unlock` after its daemon restarts, or the "
             "swarm stays down. Keep the unlock key in a vault: without it the swarm's state cannot be "
             "recovered.",
     confirm=True)

for _r in R.all_rules():
    if _r.id not in TEMPLATES.templates:
        # The id carries the canonical key, so a control keeps its guidance when an
        # edition numbers it differently.
        _key = _r.id[4:]
        TEMPLATES.manual(_r.id, _GUIDANCE.get(_key, _RUNTIME if _key.startswith("5.") else _r.remediation))
