"""
Docker host rules after the CIS Docker Benchmark: 1 host configuration,
2 Docker daemon configuration, 3 daemon configuration files, 4 container
images and build files, 5 container runtime, 6 security operations, 7 swarm.

Four editions are carried - v1.6.0, v1.7.0, v1.8.0 and v1.9.0 - and a host is
scored against the one that covers its engine release, with that document's own
numbering, levels and Automated/Manual designation. The documents renumber
section 2 (v1.8.0 added the devicemapper control) and section 4 (v1.9.0 dropped
Content trust), so a rule keeps a fixed identity and the report prints the
number the edition in use gives it.

A control the document marks Automated is scored from the collected data; one
it marks Manual is reported with the measured state for the auditor, because
the document says the expected state varies by environment. A daemon setting is
read from daemon.json and the dockerd command line, and from `docker info`
where Docker reports the effective value.
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, json_section, parse_json, section

from .audit import cis_1_6_0, cis_1_7_0, cis_1_8_0, cis_1_9_0
from .collect import NO_DOCKER, SHELL_PATHS

JSON_SECTIONS = frozenset({"DOCKER_VERSION", "DOCKER_INFO", "DAEMON_JSON", "CONTAINERS", "IMAGES"})

# Docker's default capability set: anything added beyond it needs a reason.
DEFAULT_CAPS = {"CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID", "SETUID",
                "SETFCAP", "SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE"}
SENSITIVE_DIRS = ("/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr")
LOCAL_LOG_DRIVERS = ("json-file", "local", "none", "")


# ── data access ──────────────────────────────────────────────────────────

def _dict(d, name) -> Dict[str, Any]:
    v = json_section(d, name)
    return v if isinstance(v, dict) else {}


def info(d):
    return _dict(d, "DOCKER_INFO")


def version(d):
    return _dict(d, "DOCKER_VERSION")


def daemon(d):
    return _dict(d, "DAEMON_JSON")


def containers(d) -> List[Dict[str, Any]]:
    v = json_section(d, "CONTAINERS")
    return [c for c in v if isinstance(c, dict)] if isinstance(v, list) else []


def images(d) -> List[Dict[str, Any]]:
    v = json_section(d, "IMAGES")
    return [i for i in v if isinstance(i, dict)] if isinstance(v, list) else []


def dockerd_args(d) -> List[str]:
    """The arguments the Docker daemon was started with."""
    text = section(d, "DOCKERD_ARGS").strip()
    if not text or text == "NONE":
        return []
    return text.splitlines()[0].split()


def flag(d, name) -> List[str]:
    """Values given for --name on the dockerd command line ("" for a bare flag)."""
    args, out = dockerd_args(d), []
    for i, a in enumerate(args):
        if a == f"--{name}":
            nxt = args[i + 1] if i + 1 < len(args) else ""
            out.append("" if nxt.startswith("-") else nxt)
        elif a.startswith(f"--{name}="):
            out.append(a.split("=", 1)[1])
    return out


def setting(d, key, flag_name=None):
    """daemon.json value, else the command-line value, else None."""
    cfg = daemon(d)
    if key in cfg:
        return cfg[key]
    values = flag(d, flag_name or key)
    if not values:
        return None
    v = values[-1]
    return {"": True, "true": True, "false": False}.get(v.lower(), v)


def bool_setting(d, key, flag_name=None) -> Optional[bool]:
    """A daemon setting as a boolean, or None when it is not set."""
    v = setting(d, key, flag_name)
    if v is None:
        return None
    return v if isinstance(v, bool) else str(v).lower() == "true"


def basesize_entries(d) -> List[str]:
    """The dm.basesize entries of storage-opts, whether it is a list or one flag value."""
    opts = setting(d, "storage-opts", "storage-opt")
    if opts is None:
        return []
    items = opts if isinstance(opts, list) else [opts]
    return [str(o) for o in items if "dm.basesize" in str(o)]


def files(d) -> Dict[str, List[Tuple[str, str, str, str, str]]]:
    """The FILES section: per tag, (path, owner, group, mode, kind) of each file."""
    out: Dict[str, List[Tuple[str, str, str, str, str]]] = {}
    for line in section(d, "FILES").splitlines():
        parts = line.split("|")
        if len(parts) == 6:
            out.setdefault(parts[0], []).append(tuple(parts[1:]))
    return out


def audit_paths(d) -> Dict[str, Tuple[str, bool]]:
    """Docker files and directories auditd should watch: path and whether it exists."""
    out = {}
    for line in section(d, "AUDIT_PATHS").splitlines():
        parts = line.split("|")
        if len(parts) == 3:
            out[parts[0]] = (parts[1], parts[2] == "1")
    return out


def host(d) -> Dict[str, str]:
    """The HOST section as a dict."""
    out = {}
    for line in section(d, "HOST").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def procs(d) -> Dict[str, List[str]]:
    """Processes per running container."""
    out, cur = {}, None
    for line in section(d, "CONTAINER_PROCS").splitlines():
        if line.startswith("### "):
            cur = line[4:].strip()
            out[cur] = []
        elif cur and line.strip():
            out[cur].append(line.strip())
    return out


def history(d) -> Dict[str, List[str]]:
    """Build history lines per image."""
    out, cur = {}, None
    for line in section(d, "IMAGE_HISTORY").splitlines():
        if line.startswith("### "):
            cur = line[4:].strip()
            out[cur] = []
        elif cur and line.strip():
            out[cur].append(line.strip())
    return out


def networks(d) -> Dict[str, Dict[str, Any]]:
    """Docker networks by name."""
    out = {}
    for line in section(d, "NETWORKS").splitlines():
        n = parse_json(line)
        if isinstance(n, dict) and n.get("Name"):
            out[n["Name"]] = n
    return out


def security_options(d) -> List[str]:
    return [str(o) for o in (info(d).get("SecurityOptions") or [])]


def _sec(d, name) -> bool:
    return any(o.startswith(f"name={name}") for o in security_options(d))


def name_of(c) -> str:
    return str(c.get("Name") or c.get("Id", "")[:12]).lstrip("/")


def _names(items, limit=15) -> str:
    items = list(items)
    if not items:
        return "none"
    return ", ".join(str(i) for i in items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _mode_ok(mode: str, maximum: int) -> bool:
    try:
        return int(mode, 8) & ~maximum & 0o7777 == 0
    except ValueError:
        return False


def image_label(d, image_id: str) -> str:
    """The first tag of an image, or its id when it has none."""
    for i in images(d):
        if str(i.get("Id", "")).replace("sha256:", "").startswith(image_id):
            tags = i.get("Tags") or []
            return tags[0] if tags else image_id
    return image_id


# ── rule builders ────────────────────────────────────────────────────────

# One entry per control, keyed by the number the newest document (v1.9.0) gives
# it. The key never changes: the report prints the number the edition in use
# actually uses, which is the same for most controls and different for a few
# (v1.6.0's 2.8 is v1.9.0's 2.9, and so on).
SPECS: Dict[str, Dict[str, Any]] = {}


def _spec(key, severity, check, evidence, remediation, sections=()):
    SPECS[key] = {"severity": severity, "check": check, "evidence": evidence,
                  "remediation": remediation, "sections": list(sections)}


def _manual(key, severity, guidance, evidence=None, sections=()):
    _spec(key, severity, lambda d: False, evidence or (lambda d: "Review on the host."), guidance, sections)


def _per_container(key, severity, bad, describe, remediation, sections=("CONTAINERS",)):
    """A runtime check every running container must pass."""
    def offenders(d):
        return [c for c in containers(d) if bad(c, d)]

    def evidence(d):
        running = containers(d)
        if not running:
            return "No running container on this host, so there is nothing to judge."
        bad_ones = offenders(d)
        if not bad_ones:
            return f"All {len(running)} running containers meet this check."
        return (f"{len(running)} running containers; not compliant: "
                + _names(f"{name_of(c)} ({describe(c, d)})" for c in bad_ones))

    _spec(key, severity, lambda d: not offenders(d), evidence, remediation, sections)


def _audit_rule(key, tag, label):
    def state(d):
        path, exists = audit_paths(d).get(tag, ("", False))
        return path, exists

    def watched(d, path):
        text = section(d, "AUDIT_RULES")
        return bool(re.search(r"(-w |path=|dir=)" + re.escape(path.rstrip("/")) + r"/?( |$)", text, re.M))

    def check(d):
        """Pass when the path does not exist or auditd watches it."""
        path, exists = state(d)
        if not exists:
            return True
        return section(d, "AUDIT_RULES").strip() != "NO_AUDITCTL" and watched(d, path)

    def evidence(d):
        """Whether the path exists and whether an audit rule watches it."""
        path, exists = state(d)
        if not exists:
            return f"{path or label}: not present on this host (nothing to audit)"
        if section(d, "AUDIT_RULES").strip() == "NO_AUDITCTL":
            return f"{path}: auditd is not installed (auditctl not found)"
        return f"{path}: audit watch {'present' if watched(d, path) else 'missing'}"

    _spec(key, "low", check, evidence,
          f"Add '-w {label} -k docker' to /etc/audit/rules.d/docker.rules and load it (augenrules --load).",
          ["AUDIT_RULES", "AUDIT_PATHS"])


def _file_rule(key, tag, label, owner=None, group=None, mode=None, severity="medium"):
    def bad_entries(d):
        """Files of this tag whose owner or mode is not as required."""
        out = []
        for path, o, g, m, kind in files(d).get(tag, []):
            if kind == "missing":
                continue
            if owner and (o != owner or g != group):
                out.append(f"{path} ({o}:{g})")
            if mode is not None and not _mode_ok(m, mode):
                out.append(f"{path} ({m})")
        return out

    def present(d):
        return [p for p, *_rest, kind in files(d).get(tag, []) if kind != "missing"]

    if owner:
        remediation = f"chown {owner}:{group} {label}"
    else:
        remediation = f"chmod {mode:o} {label}"
    _spec(key, severity, lambda d: not bad_entries(d),
          lambda d: (f"Not compliant: {_names(bad_entries(d))}" if bad_entries(d)
                     else f"Compliant: {_names(present(d))}" if present(d) else f"{label}: not present on this host"),
          remediation, ["FILES"])


# ── the benchmark ────────────────────────────────────────────────────────

# The paths auditd should watch. The key is the control's number in every
# edition: section 1 has never been renumbered.
AUDITED = (
    ("1.1.3", "dockerd", "/usr/bin/dockerd"), ("1.1.4", "run_containerd", "/run/containerd"),
    ("1.1.5", "docker_root", "/var/lib/docker"), ("1.1.6", "etc_docker", "/etc/docker"),
    ("1.1.7", "docker_service", "docker.service"), ("1.1.8", "containerd_sock", "containerd.sock"),
    ("1.1.9", "docker_socket", "docker.socket"), ("1.1.10", "default_docker", "/etc/default/docker"),
    ("1.1.11", "daemon_json", "/etc/docker/daemon.json"), ("1.1.12", "containerd_config", "/etc/containerd/config.toml"),
    ("1.1.13", "sysconfig_docker", "/etc/sysconfig/docker"), ("1.1.14", "containerd", "/usr/bin/containerd"),
    ("1.1.15", "containerd_shim", "/usr/bin/containerd-shim"),
    ("1.1.16", "shim_runc_v1", "/usr/bin/containerd-shim-runc-v1"),
    ("1.1.17", "shim_runc_v2", "/usr/bin/containerd-shim-runc-v2"), ("1.1.18", "runc", "/usr/bin/runc"),
)
assert {tag for _s, tag, _l in AUDITED} == set(SHELL_PATHS)

# (key, tag, label, owner, group, mode, severity). v1.6.0-v1.9.0 number section
# 3 identically; only the title wording differs.
FILE_RULES = (
    ("3.1", "docker_service", "docker.service file", "root", "root", None, "medium"),
    ("3.2", "docker_service", "docker.service file", None, None, 0o644, "medium"),
    ("3.3", "docker_socket", "docker.socket file", "root", "root", None, "medium"),
    ("3.4", "docker_socket", "docker.socket file", None, None, 0o644, "medium"),
    ("3.5", "etc_docker", "/etc/docker directory", "root", "root", None, "medium"),
    ("3.6", "etc_docker", "/etc/docker directory", None, None, 0o755, "medium"),
    ("3.7", "registry_cert", "registry certificate file", "root", "root", None, "medium"),
    ("3.8", "registry_cert", "registry certificate file", None, None, 0o444, "medium"),
    ("3.9", "tlscacert", "TLS CA certificate file", "root", "root", None, "medium"),
    ("3.10", "tlscacert", "TLS CA certificate file", None, None, 0o444, "medium"),
    ("3.11", "tlscert", "Docker server certificate file", "root", "root", None, "medium"),
    ("3.12", "tlscert", "Docker server certificate file", None, None, 0o444, "medium"),
    ("3.13", "tlskey", "Docker server certificate key file", "root", "root", None, "high"),
    ("3.14", "tlskey", "Docker server certificate key file", None, None, 0o400, "high"),
    ("3.15", "docker_sock", "Docker socket file", "root", "docker", None, "high"),
    ("3.16", "docker_sock", "Docker socket file", None, None, 0o660, "high"),
    ("3.17", "daemon_json", "daemon.json file", "root", "root", None, "medium"),
    ("3.18", "daemon_json", "daemon.json file", None, None, 0o644, "medium"),
    ("3.19", "default_docker", "/etc/default/docker file", "root", "root", None, "medium"),
    ("3.20", "default_docker", "/etc/default/docker file", None, None, 0o644, "medium"),
    ("3.21", "sysconfig_docker", "/etc/sysconfig/docker file", None, None, 0o644, "medium"),
    ("3.22", "sysconfig_docker", "/etc/sysconfig/docker file", "root", "root", None, "medium"),
    ("3.23", "containerd_sock", "Containerd socket file", "root", "root", None, "high"),
    ("3.24", "containerd_sock", "Containerd socket file", None, None, 0o660, "high"),
)


def _icc_effective(d) -> Optional[str]:
    bridge = networks(d).get("bridge")
    return None if bridge is None else str((bridge.get("Options") or {}).get("com.docker.network.bridge.enable_icc"))


def _insecure(d) -> List[str]:
    reg = info(d).get("RegistryConfig") or {}
    out = [c for c in (reg.get("InsecureRegistryCIDRs") or []) if c not in ("127.0.0.0/8", "::1/128")]
    out += [n for n, v in (reg.get("IndexConfigs") or {}).items()
            if isinstance(v, dict) and v.get("Secure") is False and n not in out]
    return out


def _tcp_hosts(d) -> List[str]:
    hosts = daemon(d).get("hosts") or []
    hosts = hosts if isinstance(hosts, list) else [hosts]
    args = dockerd_args(d)
    hosts += flag(d, "host")
    hosts += [args[i + 1] for i, a in enumerate(args) if a == "-H" and i + 1 < len(args)]
    hosts += [a[2:].lstrip("=") for a in args if a.startswith("-H") and len(a) > 2]
    return [h for h in hosts if str(h).startswith("tcp://")]


def _tls_ok(d) -> bool:
    if not _tcp_hosts(d):
        return True
    return bool(bool_setting(d, "tlsverify") and setting(d, "tlscacert") and setting(d, "tlscert")
                and setting(d, "tlskey"))


def _ports(c) -> List[Tuple[str, str, str]]:
    """(container port, host ip, host port) for each published binding."""
    out = []
    for cport, bindings in (c.get("Ports") or {}).items():
        for b in bindings or []:
            out.append((cport, str(b.get("HostIp") or ""), str(b.get("HostPort") or "")))
    return out


def _sensitive_mounts(c) -> List[str]:
    out = []
    for m in c.get("Mounts") or []:
        src = str(m.get("Source") or "").rstrip("/") or "/"
        if m.get("Type") not in (None, "bind"):
            continue
        if src == "/" or any(src == s or src.startswith(s + "/") for s in SENSITIVE_DIRS):
            out.append(f"{src}{'' if m.get('RW') is False else ' rw'}")
    return out


def _secopts(c) -> List[str]:
    return [str(o) for o in ((c.get("HostConfig") or {}).get("SecurityOpt") or [])]


def _hc(c):
    return c.get("HostConfig") or {}


def _added_caps(c) -> List[str]:
    caps = [str(x).upper().replace("CAP_", "") for x in (_hc(c).get("CapAdd") or [])]
    return [x for x in caps if x == "ALL" or x not in DEFAULT_CAPS]


def _restart_ok(c) -> bool:
    rp = _hc(c).get("RestartPolicy") or {}
    name = rp.get("Name") or "no"
    return name == "no" or (name == "on-failure" and 0 < int(rp.get("MaximumRetryCount") or 0) <= 5)


def _update_alone(lines: List[str]) -> bool:
    return any(re.search(r"\b(apt-get|apt|yum|dnf|apk|zypper)\s+update\b", ln) and not re.search(
        r"\b(install|upgrade|add)\b", ln) for ln in lines)


def _uses_add(lines: List[str]) -> bool:
    for ln in lines:
        m = re.match(r"^(?:/bin/sh -c #\(nop\)\s+)?ADD\s+(\S+)", ln)
        # A base image's root filesystem ("ADD file:<hash> in /", "ADD rootfs.tar.xz /") is not a build choice.
        if m and not re.match(r"^(file:[0-9a-f]+|[\w.-]*rootfs[\w.-]*\.tar(\.\w+)?)$", m.group(1)):
            return True
    return False


SECRET_IN_HISTORY = re.compile(r"\b[A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*=", re.I)


def _register_specs() -> None:
    """The checks of every control, in the newest document's order."""

    # 1 Host configuration ────────────────────────────────────────────────
    _spec("1.1.1", "medium",
          lambda d: (host(d).get("root") or "").split("|")[1:2] == ["separate"],
          lambda d: "Docker root: " + (host(d).get("root") or "unknown").replace("|", " · "),
          "Mount the Docker root directory (DockerRootDir) on its own partition or logical volume.", ["HOST"])
    _manual("1.1.2", "high",
            "Members of the docker group have root-equivalent access; keep only administrators in it "
            "(gpasswd -d <user> docker).",
            lambda d: "docker group: " + (host(d).get("group") or "unknown"), ["HOST"])
    for key, tag, label in AUDITED:
        _audit_rule(key, tag, label)
    _manual("1.2.1", "medium",
            "Harden the host OS (CIS Linux benchmark); run the Linux audit on this host.",
            lambda d: section(d, "OS_RELEASE").splitlines()[0] if section(d, "OS_RELEASE") else "",
            ["OS_RELEASE"])
    _manual("1.2.2", "medium",
            "Compare with the current Docker Engine release and the CVE findings for this asset.",
            lambda d: f"Docker Engine {(version(d).get('Server') or {}).get('Version')}", ["DOCKER_VERSION"])

    # 2 Docker daemon configuration ───────────────────────────────────────
    _manual("2.1", "medium",
            "Consider rootless mode (dockerd-rootless-setuptool.sh install) where its limitations are acceptable.",
            lambda d: f"rootless = {_sec(d, 'rootless')}", ["DOCKER_INFO"])
    _spec("2.2", "medium",
          lambda d: _icc_effective(d) in (None, "false"),
          lambda d: (f"default bridge enable_icc = {_icc_effective(d)}; configured icc = {setting(d, 'icc')}"
                     + (" (configured, not yet in effect: the default bridge keeps its setting until Docker "
                        "restarts with no container attached to it)"
                        if bool_setting(d, "icc") is False and _icc_effective(d) == "true" else "")),
          "Set \"icc\": false in /etc/docker/daemon.json and restart Docker.", ["NETWORKS", "DAEMON_JSON"])
    _spec("2.3", "low",
          lambda d: str(setting(d, "log-level") or "info").lower() == "info" and not info(d).get("Debug"),
          lambda d: f"log-level = {setting(d, 'log-level') or 'info (default)'}, debug = {info(d).get('Debug')}",
          "Set \"log-level\": \"info\" in daemon.json (or remove it).", ["DAEMON_JSON", "DOCKER_INFO"])
    _spec("2.4", "medium",
          lambda d: bool_setting(d, "iptables") is not False,
          lambda d: f"iptables = {setting(d, 'iptables') if setting(d, 'iptables') is not None else 'true (default)'}",
          "Remove \"iptables\": false (and --iptables=false) so Docker manages its firewall rules.", ["DAEMON_JSON"])
    _spec("2.5", "high",
          lambda d: not _insecure(d) and not daemon(d).get("insecure-registries"),
          lambda d: f"insecure registries: {_names(_insecure(d) or daemon(d).get('insecure-registries') or [])}",
          "Remove insecure-registries; give each registry a trusted TLS certificate.", ["DOCKER_INFO", "DAEMON_JSON"])
    _spec("2.6", "medium",
          lambda d: info(d).get("Driver") != "aufs", lambda d: f"storage driver = {info(d).get('Driver')}",
          "Move to overlay2 (or the containerd snapshotter).", ["DOCKER_INFO"])
    _spec("2.7", "medium",
          lambda d: info(d).get("Driver") != "devicemapper", lambda d: f"storage driver = {info(d).get('Driver')}",
          "Move to overlay2 (or the containerd snapshotter).", ["DOCKER_INFO"])
    _spec("2.8", "high", _tls_ok,
          lambda d: (f"TCP listeners: {_names(_tcp_hosts(d))}; tlsverify = {setting(d, 'tlsverify')}"
                     if _tcp_hosts(d) else "The daemon listens on the local socket only"),
          "Give a TCP listener tlsverify with tlscacert, tlscert and tlskey, or remove it.",
          ["DAEMON_JSON", "DOCKERD_ARGS"])
    _spec("2.9", "low",
          lambda d: bool((setting(d, "default-ulimits", "default-ulimit") or {}).get("nofile"))
          if isinstance(setting(d, "default-ulimits", "default-ulimit"), dict) else False,
          lambda d: f"default-ulimits = {setting(d, 'default-ulimits', 'default-ulimit')}",
          "Set default-ulimits (nofile, nproc) in daemon.json to values the workloads need.", ["DAEMON_JSON"])
    _spec("2.10", "medium",
          lambda d: _sec(d, "userns") or bool(setting(d, "userns-remap")),
          lambda d: f"userns active = {_sec(d, 'userns')}; userns-remap = {setting(d, 'userns-remap')}",
          "Set \"userns-remap\": \"default\" in daemon.json and restart Docker.", ["DOCKER_INFO", "DAEMON_JSON"])
    # 2.11 and 2.12: the document marks them Manual because whether an override is
    # *needed* is the site's call - but it is measurable whether one is set, and
    # removing it is a fix. The check below is what the control means when the
    # answer is "no override"; the document's Manual label is left as it is, and the
    # fix proves the new state itself.
    _spec("2.11", "low",
          lambda d: setting(d, "cgroup-parent") is None,
          lambda d: f"cgroup-parent = {setting(d, 'cgroup-parent') or 'default'}",
          "Leave cgroup-parent at its default unless a specific cgroup is required.",
          ["DAEMON_JSON", "DOCKERD_ARGS"])
    _spec("2.12", "low",
          lambda d: not basesize_entries(d),
          lambda d: f"storage-opts = {setting(d, 'storage-opts', 'storage-opt')}",
          "Do not set dm.basesize unless needed.", ["DAEMON_JSON", "DOCKERD_ARGS"])
    _spec("2.13", "medium",
          lambda d: bool(setting(d, "authorization-plugins", "authorization-plugin")),
          lambda d: f"authorization-plugins = {setting(d, 'authorization-plugins', 'authorization-plugin')}",
          "Install an authorization plugin and list it in authorization-plugins.", ["DAEMON_JSON"])
    _spec("2.14", "medium",
          lambda d: str(info(d).get("LoggingDriver") or "") not in LOCAL_LOG_DRIVERS,
          lambda d: f"logging driver = {info(d).get('LoggingDriver')}",
          "Set log-driver to a remote driver (syslog with syslog-address, gelf, fluentd, ...).", ["DOCKER_INFO"])
    _spec("2.15", "medium",
          lambda d: bool_setting(d, "no-new-privileges") is True,
          lambda d: f"no-new-privileges = {setting(d, 'no-new-privileges')}",
          "Set \"no-new-privileges\": true in daemon.json and restart Docker.", ["DAEMON_JSON"])
    _spec("2.16", "low",
          lambda d: info(d).get("LiveRestoreEnabled") is True,
          lambda d: f"LiveRestoreEnabled = {info(d).get('LiveRestoreEnabled')}",
          "Set \"live-restore\": true in daemon.json (not with swarm mode).", ["DOCKER_INFO"])
    _spec("2.17", "low",
          lambda d: bool_setting(d, "userland-proxy") is False,
          lambda d: f"userland-proxy = {setting(d, 'userland-proxy') if setting(d, 'userland-proxy') is not None else 'true (default)'}",
          "Set \"userland-proxy\": false in daemon.json and restart Docker.", ["DAEMON_JSON"])
    _manual("2.18", "low",
            "Apply a custom seccomp profile (seccomp-profile) only where the default one is too permissive "
            "for the workloads.",
            lambda d: "security options: " + _names(security_options(d)), ["DOCKER_INFO"])
    _spec("2.19", "low",
          lambda d: info(d).get("ExperimentalBuild") is not True,
          lambda d: f"ExperimentalBuild = {info(d).get('ExperimentalBuild')}",
          "Remove \"experimental\": true from daemon.json.", ["DOCKER_INFO"])

    # 3 Docker daemon configuration files ─────────────────────────────────
    for key, tag, label, owner, group, mode, severity in FILE_RULES:
        _file_rule(key, tag, label, owner, group, mode, severity)

    # 4 Container images and build file ───────────────────────────────────
    _per_container("4.1", "medium",
                   lambda c, d: str(c.get("User") or "") in ("", "0", "root", "0:0", "root:root"),
                   lambda c, d: f"user {c.get('User') or 'root (default)'}",
                   "Add a USER instruction to the Dockerfile (or run with --user).")
    _manual("4.2", "high",
            "Pull only from trusted registries and verify image provenance.",
            lambda d: "images: " + _names(t for i in images(d) for t in (i.get("Tags") or ["<untagged>"])),
            ["IMAGES"])
    _manual("4.3", "medium",
            "Build minimal images (slim/distroless bases, no tools the service does not need).")
    _manual("4.4", "high",
            "Scan images regularly and rebuild them on patched base images.",
            lambda d: "image build dates: " + _names(f"{(i.get('Tags') or ['<untagged>'])[0]} ({str(i.get('Created'))[:10]})"
                                                     for i in images(d)), ["IMAGES"])
    # v1.9.0 dropped the Content trust control; v1.6.0-v1.8.0 carry it as 4.5 and
    # number the rest of section 4 one higher.
    _manual("4.5CT", "high",
            "Set DOCKER_CONTENT_TRUST=1 for the accounts that build and pull images and sign the images "
            "(docker trust sign).",
            lambda d: f"DOCKER_CONTENT_TRUST in the shell profile: {host(d).get('content_trust') or 'not set'}",
            ["HOST"])
    _spec("4.5", "low",
          lambda d: not [i for i in images(d) if i.get("Tags") and not i.get("Healthcheck")],
          lambda d: "Images without HEALTHCHECK: " + _names(
              i["Tags"][0] for i in images(d) if i.get("Tags") and not i.get("Healthcheck")),
          "Add a HEALTHCHECK instruction to each image's Dockerfile.", ["IMAGES"])
    _spec("4.6", "low",
          lambda d: not [i for i, h in history(d).items() if _update_alone(h)],
          lambda d: "Images with a lone update instruction: " + _names(
              image_label(d, i) for i, h in history(d).items() if _update_alone(h)),
          "Combine the update with the install in one RUN instruction.", ["IMAGE_HISTORY"])
    _manual("4.7", "medium",
            "Remove setuid/setgid bits in the Dockerfile (find / -perm /6000 -type f -exec chmod a-s {} +).")
    _spec("4.8", "low",
          lambda d: not [i for i, h in history(d).items() if _uses_add(h)],
          lambda d: "Images built with ADD: " + _names(image_label(d, i) for i, h in history(d).items() if _uses_add(h)),
          "Use COPY instead of ADD in the Dockerfiles.", ["IMAGE_HISTORY"])
    _manual("4.9", "high",
            "Pass secrets at run time (docker secrets, BuildKit --secret), never as ENV or ARG.",
            lambda d: "Image history with secret-like build arguments: " + _names(
                image_label(d, i) for i, h in history(d).items() if any(SECRET_IN_HISTORY.search(x) for x in h)),
            ["IMAGE_HISTORY"])
    _manual("4.10", "medium", "Install packages only from signed repositories (GPG-verified).")
    _manual("4.11", "medium", "Validate signatures of artifacts copied into images.")

    # 5 Container runtime ─────────────────────────────────────────────────
    _spec("5.1", "medium",
          lambda d: ((info(d).get("Swarm") or {}).get("LocalNodeState") or "inactive") != "active",
          lambda d: f"Swarm LocalNodeState = {(info(d).get('Swarm') or {}).get('LocalNodeState')}",
          "If the host is not part of a swarm on purpose: docker swarm leave.", ["DOCKER_INFO"])
    _per_container("5.2", "medium",
                   lambda c, d: _sec(d, "apparmor") and str(c.get("AppArmorProfile") or "") in ("", "unconfined"),
                   lambda c, d: f"AppArmor profile {c.get('AppArmorProfile') or 'none'}",
                   "Run containers with an AppArmor profile (docker-default or a custom one).",
                   sections=("CONTAINERS", "DOCKER_INFO"))
    _per_container("5.3", "medium",
                   lambda c, d: _sec(d, "selinux") and not any(o.startswith("label") for o in _secopts(c)),
                   lambda c, d: f"security options {_secopts(c) or 'none'}",
                   "Run containers with --security-opt label=... on SELinux hosts.",
                   sections=("CONTAINERS", "DOCKER_INFO"))
    _per_container("5.4", "high",
                   lambda c, d: bool(_added_caps(c)), lambda c, d: f"added {', '.join(_added_caps(c))}",
                   "Drop all capabilities and add back only the ones needed (--cap-drop=all --cap-add=...).")
    _per_container("5.5", "high",
                   lambda c, d: bool(_hc(c).get("Privileged")), lambda c, d: "privileged",
                   "Run the container without --privileged.")
    _per_container("5.6", "high",
                   lambda c, d: bool(_sensitive_mounts(c)), lambda c, d: _names(_sensitive_mounts(c)),
                   "Do not bind-mount /, /boot, /dev, /etc, /lib, /proc, /sys or /usr.")
    _per_container("5.7", "medium",
                   lambda c, d: "sshd" in procs(d).get(str(c.get("Id", ""))[:12], []), lambda c, d: "runs sshd",
                   "Remove sshd from the image; use docker exec for access.", sections=("CONTAINERS", "CONTAINER_PROCS"))
    _per_container("5.8", "medium",
                   lambda c, d: any(p[2].isdigit() and int(p[2]) < 1024 for p in _ports(c)),
                   lambda c, d: _names(f"{p[2]}->{p[0]}" for p in _ports(c) if p[2].isdigit() and int(p[2]) < 1024),
                   "Publish container ports on host ports above 1024 (or behind a reverse proxy).")
    _manual("5.9", "medium",
            "Publish only the ports the service needs.",
            lambda d: "published: " + _names(f"{name_of(c)} {p[1] or '*'}:{p[2]}->{p[0]}"
                                             for c in containers(d) for p in _ports(c)))
    _per_container("5.10", "high",
                   lambda c, d: _hc(c).get("NetworkMode") == "host", lambda c, d: "network host",
                   "Run the container without --network=host.")
    _per_container("5.11", "medium",
                   lambda c, d: not _hc(c).get("Memory"), lambda c, d: "no memory limit",
                   "Run with --memory (and --memory-swap).")
    _per_container("5.12", "low",
                   lambda c, d: _hc(c).get("CpuShares") in (None, 0, 1024) and not _hc(c).get("NanoCpus"),
                   lambda c, d: "no CPU shares or limit", "Run with --cpu-shares (or --cpus).")
    _per_container("5.13", "medium",
                   lambda c, d: not _hc(c).get("ReadonlyRootfs"), lambda c, d: "writable root filesystem",
                   "Run with --read-only and mount writable paths as volumes or tmpfs.")
    _per_container("5.14", "medium",
                   lambda c, d: any(p[1] in ("", "0.0.0.0", "::") for p in _ports(c)),
                   lambda c, d: _names(f"{p[1] or '*'}:{p[2]}" for p in _ports(c) if p[1] in ("", "0.0.0.0", "::")),
                   "Publish ports on a specific address (-p 10.0.0.5:8080:80).")
    _per_container("5.15", "low",
                   lambda c, d: not _restart_ok(c),
                   lambda c, d: f"restart {(_hc(c).get('RestartPolicy') or {}).get('Name')}:"
                                f"{(_hc(c).get('RestartPolicy') or {}).get('MaximumRetryCount')}",
                   "Use --restart=on-failure:5.")
    _per_container("5.16", "high",
                   lambda c, d: _hc(c).get("PidMode") == "host", lambda c, d: "pid host", "Run without --pid=host.")
    _per_container("5.17", "high",
                   lambda c, d: _hc(c).get("IpcMode") == "host", lambda c, d: "ipc host", "Run without --ipc=host.")
    _per_container("5.18", "medium",
                   lambda c, d: bool(_hc(c).get("Devices")),
                   lambda c, d: _names(x.get("PathOnHost") for x in _hc(c).get("Devices") or []),
                   "Do not pass host devices with --device unless required.")
    _manual("5.19", "low",
            "Override ulimits per container only where needed.",
            lambda d: "overrides: " + _names(f"{name_of(c)} {_hc(c).get('Ulimits')}" for c in containers(d)
                                             if _hc(c).get("Ulimits")))
    _per_container("5.20", "medium",
                   lambda c, d: any(m.get("Propagation") in ("shared", "rshared") for m in c.get("Mounts") or []),
                   lambda c, d: "shared mount propagation", "Do not mount volumes with shared propagation.")
    _per_container("5.21", "medium",
                   lambda c, d: _hc(c).get("UTSMode") == "host", lambda c, d: "uts host", "Run without --uts=host.")
    _per_container("5.22", "high",
                   lambda c, d: any(re.match(r"seccomp[=:]unconfined", o) for o in _secopts(c)),
                   lambda c, d: "seccomp unconfined", "Run without --security-opt seccomp=unconfined.")
    _manual("5.23", "high", "Do not use docker exec --privileged; review audit logs for its use.")
    _manual("5.24", "medium", "Do not use docker exec --user=root; review audit logs for its use.")
    _per_container("5.25", "low",
                   lambda c, d: bool(_hc(c).get("CgroupParent")),
                   lambda c, d: f"cgroup parent {_hc(c).get('CgroupParent')}",
                   "Leave --cgroup-parent at the default unless required.")
    _per_container("5.26", "high",
                   lambda c, d: bool_setting(d, "no-new-privileges") is not True and not any(
                       re.match(r"no-new-privileges(?:[=:]true)?$", o) for o in _secopts(c)),
                   lambda c, d: "no-new-privileges not set",
                   "Run with --security-opt=no-new-privileges (or set it daemon-wide).",
                   sections=("CONTAINERS", "DAEMON_JSON"))
    _per_container("5.27", "low",
                   lambda c, d: not c.get("Health"), lambda c, d: "no health check",
                   "Give the image a HEALTHCHECK or run with --health-cmd.")
    _manual("5.28", "low",
            "Pull images before running them and pin by digest where reproducibility matters.")
    _per_container("5.29", "medium",
                   lambda c, d: not (_hc(c).get("PidsLimit") or 0) > 0, lambda c, d: "no PIDs limit",
                   "Run with --pids-limit.")
    _per_container("5.30", "low",
                   lambda c, d: "bridge" in (c.get("Networks") or []), lambda c, d: "on the default bridge",
                   "Attach containers to user-defined networks.")
    _per_container("5.31", "medium",
                   lambda c, d: _hc(c).get("UsernsMode") == "host", lambda c, d: "userns host",
                   "Run without --userns=host.")
    _per_container("5.32", "high",
                   lambda c, d: any("docker.sock" in str(m.get("Source") or "") for m in c.get("Mounts") or []),
                   lambda c, d: "docker.sock mounted", "Do not mount /var/run/docker.sock into containers.")

    # 6 Docker security operations ────────────────────────────────────────
    _manual("6.1", "low",
            "Remove images that no container uses (docker image prune -a after review).",
            lambda d: f"{host(d).get('images')} images, {host(d).get('dangling')} dangling", ["HOST"])
    _manual("6.2", "low",
            "Remove stopped containers that are no longer needed (docker container prune after review).",
            lambda d: f"{host(d).get('containers_all')} containers, {host(d).get('containers_running')} running",
            ["HOST"])

    # 7 Swarm configuration ───────────────────────────────────────────────
    _manual("7.1", "medium",
            "Run an odd number of manager nodes (at least three) so the swarm keeps a quorum.")
    _manual("7.2", "medium",
            "Publish service ports on a named host interface (--publish mode=host,target=<port>,published=<port>,...).")
    _manual("7.3", "medium", "Create overlay networks with --opt encrypted.")
    _manual("7.4", "medium",
            "Store secrets with docker secret create instead of environment variables or files.")
    _manual("7.5", "medium", "Enable auto-lock: docker swarm update --autolock=true.")
    _manual("7.6", "low", "Rotate the key with docker swarm unlock-key --rotate on a schedule.")
    _manual("7.7", "low",
            "Set --dispatcher-heartbeat and --max-snapshots / --snapshot-interval so node certificates rotate.")
    _manual("7.8", "low", "Rotate the swarm CA with docker swarm ca --rotate.")
    _manual("7.9", "medium",
            "Use --data-path-addr / --data-path-port so service traffic does not share the management plane.")


_register_specs()


# ── editions ─────────────────────────────────────────────────────────────

# Every document uploaded for this family, newest last. All four number section 1
# and section 3 identically; section 2 gained the devicemapper control in v1.8.0
# (which moved the controls after it up by one), and v1.9.0 dropped the Content
# trust control from section 4 and renumbered the rest.
EDITIONS = {
    cis_1_6_0.BENCHMARK: cis_1_6_0,
    cis_1_7_0.BENCHMARK: cis_1_7_0,
    cis_1_8_0.BENCHMARK: cis_1_8_0,
    cis_1_9_0.BENCHMARK: cis_1_9_0,
}
NEWEST = cis_1_9_0.BENCHMARK


def release_of(dump: str) -> Tuple[int, int, int]:
    """The Docker Engine release the daemon reports: "24.0.7" -> (24, 0, 7)."""
    v = str((version(dump).get("Server") or {}).get("Version") or "")
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", v)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else (0, 0, 0)


def edition_for(release: Tuple[int, int, int]) -> Optional[str]:
    """The document that covers this engine release, or None when none does.

    The documents state the engine they were written for: v1.6.0 names 20.10 and
    the three later ones all name 26.1. So an engine below 26.1 is scored against
    v1.6.0 - the only document whose audience statement covers it - and 26.1 or
    later against the newest document, which is what CIS itself tells an assessor
    to do when more than one applies.
    """
    if release >= (26, 1, 0):
        return cis_1_9_0.BENCHMARK
    if release >= (20, 10, 0):
        return cis_1_6_0.BENCHMARK
    return None


def benchmark_for(dump: str) -> str:
    """The document the host's own engine release is scored against.

    An engine on a release line newer than the document names is still scored
    against it; the label then says which release the host runs, so the report
    does not imply the host was measured against its own document.
    """
    release = release_of(dump)
    edition = edition_for(release)
    if edition is None:
        return NEWEST
    if release[:2] > EDITIONS[edition].RELEASE[:2]:
        return (f"{edition}; the host runs {'.'.join(str(n) for n in release)}, "
                f"newer than the document")
    return edition


def build_rules(edition: str = NEWEST) -> List[BenchmarkRule]:
    """The rules of one document: its own numbering, levels and assessment status.

    A control the document marks Automated is scored from the collected data; one
    it marks Manual is reported with the measured state for the auditor to judge,
    because the document says the expected state varies by environment.
    """
    doc = EDITIONS[edition]
    rules: List[BenchmarkRule] = []
    for key, section_number, level, manual, title in doc.CONTROLS:
        spec = SPECS[key]
        rules.append(BenchmarkRule(
            id=f"DKR-{key}", section=section_number, title=title, severity=spec["severity"],
            level=f"L{level}", check_fn=spec["check"], evidence_fn=spec["evidence"],
            remediation=spec["remediation"], description=title, manual=manual,
            data_sections=list(spec["sections"]), source="CIS"))
    return rules


def all_rules() -> List[BenchmarkRule]:
    """Every control any of the four documents carries, in the newest one's order."""
    out = build_rules(NEWEST)
    seen = {r.id for r in out}
    for edition in (cis_1_8_0.BENCHMARK, cis_1_7_0.BENCHMARK, cis_1_6_0.BENCHMARK):
        for rule in build_rules(edition):
            if rule.id not in seen:
                out.append(rule)
                seen.add(rule.id)
    return out


def rules_for(dump: str) -> List[BenchmarkRule]:
    """The rules for a dump; ValueError when Docker is not installed, the daemon does not answer,
    or the engine is older than the oldest document."""
    if section(dump, "DOCKER_VERSION").strip() == NO_DOCKER:
        raise ValueError("Docker is not installed on this host (the docker command was not found).")
    if not (version(dump).get("Server")):
        raise ValueError("The Docker daemon is not running or not reachable on this host.")
    release = release_of(dump)
    edition = edition_for(release)
    if edition is None:
        raise ValueError(f"The Docker benchmarks here cover Docker Engine 20.10 and later; the daemon reports "
                         f"{'.'.join(str(n) for n in release)}.")
    return build_rules(edition)


def describe(dump: str) -> str:
    """One-line description of the audited host for the session (engine version, OS, running
    containers).
    """
    os_name = next((ln.split("=", 1)[1].strip('"') for ln in section(dump, "OS_RELEASE").splitlines()
                    if ln.startswith("PRETTY_NAME=")), "Linux")
    return (f"Docker Engine {(version(dump).get('Server') or {}).get('Version')} on {os_name}, "
            f"{len(containers(dump))} running containers")
