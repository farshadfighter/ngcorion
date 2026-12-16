"""
File-bundle restore for SSH hosts whose "configuration" is a set of files
(Linux, Apache, MongoDB).

A backup of these families is the text bundle built by
app/modules/shared/hardening_backup.build_file_bundle_command:

    ##### BEGIN FILE: /etc/ssh/sshd_config #####
    <exact file content>
    <one extra newline added by `echo ""`>
    ##### END FILE: /etc/ssh/sshd_config #####

This module turns bundles back into {path: content}, diffs two of them, and
produces the restore plan. Every path is checked against the family's own
backup path globs: a restore can only ever write the files that family backs
up, whatever a (possibly tampered) backup row contains.
"""
import base64
import difflib
import fnmatch
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.modules.backup.restore.config_tree import ConfigDiff, DiffLine, DiffSection

_BEGIN = re.compile(r"^##### BEGIN FILE: (.+) #####$")
_END = "##### END FILE: {} #####"

# Per family: how to validate the new files and make the service pick them up.
# Validation runs BEFORE the reload; a failed validation restores the old files.
FAMILY_SERVICES = {
    "linux": {
        "validate": [("sshd", "/etc/ssh/sshd_config*", "sshd -t")],
        "reload": [("sshd", "/etc/ssh/sshd_config*",
                    "systemctl reload sshd 2>/dev/null || systemctl reload ssh")],
    },
    "apache": {
        "validate": [("apache", "*", "apachectl -t 2>&1 || apache2ctl -t 2>&1 || httpd -t 2>&1")],
        "reload": [("apache", "*",
                    "systemctl reload apache2 2>/dev/null || systemctl reload httpd")],
    },
    "mongodb": {
        "validate": [],
        "reload": [("mongod", "*", "systemctl restart mongod && sleep 3 && systemctl is-active mongod")],
    },
    "nginx": {
        # The whole test is the validation: a broken file is caught before the reload,
        # which is what keeps a bad config from taking the site down.
        "validate": [("nginx", "*", "nginx -t 2>&1")],
        "reload": [("nginx", "*", "systemctl reload nginx 2>/dev/null || nginx -s reload")],
    },
    "tomcat": {
        # Tomcat's XML cannot be validated without starting the JVM, so the
        # revert only has to put the files back and restart whatever unit runs
        # it. Best effort: a host started from catalina.sh has no unit.
        "validate": [],
        "reload": [("tomcat", "*",
                    'u=$(systemctl list-units --type=service --all --no-legend 2>/dev/null '
                    '| awk \'{print $1}\' | grep -i tomcat | head -1); '
                    '[ -n "$u" ] && systemctl restart "$u" 2>/dev/null; true')],
    },
    "vcenter": {
        # The VCSA appliance is Photon OS: sshd, rsyslog and ntpd are ordinary units.
        "validate": [("sshd", "/etc/ssh/sshd_config*", "sshd -t")],
        "reload": [("sshd", "/etc/ssh/sshd_config*", "systemctl restart sshd"),
                   ("rsyslog", "/etc/rsyslog.conf", "systemctl restart rsyslog"),
                   ("ntp", "/etc/ntp.conf", "systemctl restart ntpd 2>/dev/null || true")],
    },
    "docker": {
        "validate": [("docker", "/etc/docker/daemon.json",
                      "dockerd --validate --config-file /etc/docker/daemon.json 2>&1 || true")],
        "reload": [("docker", "/etc/docker/*",
                    "systemctl restart docker 2>/dev/null || service docker restart")],
    },
    "kubernetes": {
        "validate": [],
        "reload": [("kubelet", "/etc/kubernetes/*",
                    "systemctl restart kubelet 2>/dev/null || true")],
    },
    "mysql": {
        "validate": [],
        "reload": [("mysql", "*",
                    "systemctl restart mysqld 2>/dev/null || systemctl restart mysql 2>/dev/null || true")],
    },
    "mariadb": {
        "validate": [],
        "reload": [("mariadb", "*",
                    "systemctl restart mariadb 2>/dev/null || systemctl restart mysqld 2>/dev/null || true")],
    },
    "postgresql": {
        "validate": [],
        "reload": [("postgresql", "*",
                    "systemctl restart postgresql 2>/dev/null || systemctl restart postgresql-* 2>/dev/null || true")],
    },
}

VCENTER_BACKUP_PATHS = [
    "/etc/ssh/sshd_config",
    "/etc/ntp.conf",
    "/etc/rsyslog.conf",
    "/etc/vmware-vpx/vpxd.cfg",
]

DOCKER_BACKUP_PATHS = [
    "/etc/docker/daemon.json",
    "/etc/docker/*.json",
    "/etc/audit/rules.d/docker.rules",
    "/etc/default/docker",
    "/etc/sysconfig/docker",
    "/etc/systemd/system/docker.service.d/*.conf",
]

KUBERNETES_BACKUP_PATHS = [
    "/etc/kubernetes/manifests/*.yaml",
    "/etc/kubernetes/*.conf",
    "/etc/kubernetes/kubelet.conf",
    "/etc/kubernetes/ngcorion-backup/*",
    "/var/lib/kubelet/config.yaml",
    "/etc/systemd/system/kubelet.service.d/*.conf",
]

MYSQL_BACKUP_PATHS = [
    "/etc/mysql/my.cnf",
    "/etc/mysql/conf.d/*.cnf",
    "/etc/mysql/mysql.conf.d/*.cnf",
    "/etc/my.cnf",
    "/etc/my.cnf.d/*.cnf",
    "/var/lib/mysql/mysqld-auto.cnf",
]

MARIADB_BACKUP_PATHS = [
    "/etc/mysql/my.cnf",
    "/etc/mysql/mariadb.conf.d/*.cnf",
    "/etc/mysql/conf.d/*.cnf",
    "/etc/my.cnf",
    "/etc/my.cnf.d/*.cnf",
    "/var/lib/mysql/mysqld-auto.cnf",
]

POSTGRESQL_BACKUP_PATHS = [
    "/etc/postgresql/*/main/postgresql.conf",
    "/etc/postgresql/*/main/pg_hba.conf",
    "/etc/postgresql/*/main/pg_ident.conf",
    "/var/lib/postgresql/*/main/postgresql.auto.conf",
    "/var/lib/postgresql/*/main/pg_hba.conf",
    "/var/lib/pgsql/data/postgresql.conf",
    "/var/lib/pgsql/data/postgresql.auto.conf",
    "/var/lib/pgsql/data/pg_hba.conf",
]

# What an nginx server's configuration is made of. Globs, so a site added after this
# release is covered without a code change.
NGINX_BACKUP_PATHS = [
    "/etc/nginx/nginx.conf",
    "/etc/nginx/mime.types",
    "/etc/nginx/conf.d/*.conf",
    "/etc/nginx/sites-available/*",
    "/etc/nginx/sites-enabled/*",
    "/etc/nginx/snippets/*.conf",
    "/etc/nginx/dhparam.pem",
]


def family_paths(family: str) -> List[str]:
    """The files a backup of this family contains (the same list the backup uses), which is also the
    allowlist a restore may write.
    """
    if family == "linux":
        from app.modules.linux.hardening.ssh_executor import LINUX_BACKUP_PATHS
        return LINUX_BACKUP_PATHS
    if family == "apache":
        from app.modules.apache.hardening.ssh_executor import APACHE_BACKUP_PATHS
        return APACHE_BACKUP_PATHS
    if family == "mongodb":
        from app.modules.mongodb.hardening.ssh_executor import MONGODB_BACKUP_PATHS
        return MONGODB_BACKUP_PATHS
    if family == "nginx":
        return NGINX_BACKUP_PATHS
    if family == "tomcat":
        from app.modules.tomcat.hardening.ssh_executor import TOMCAT_BACKUP_PATHS
        return TOMCAT_BACKUP_PATHS
    if family == "vcenter":
        return VCENTER_BACKUP_PATHS
    if family == "docker":
        return DOCKER_BACKUP_PATHS
    if family == "kubernetes":
        return KUBERNETES_BACKUP_PATHS
    if family == "mysql":
        return MYSQL_BACKUP_PATHS
    if family == "mariadb":
        return MARIADB_BACKUP_PATHS
    if family == "postgresql":
        return POSTGRESQL_BACKUP_PATHS
    raise ValueError(f"Not a file-bundle family: {family}")


def path_allowed(path: str, family: str) -> bool:
    if not path.startswith("/") or posixpath.normpath(path) != path or "\n" in path:
        return False
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in family_paths(family))


def parse_bundle(text: str) -> Dict[str, str]:
    """Split a file-bundle backup into {path: content}."""
    files: Dict[str, str] = {}
    lines = (text or "").split("\n")
    i = 0
    while i < len(lines):
        m = _BEGIN.match(lines[i])
        i += 1
        if not m:
            continue
        path = m.group(1)
        end = _END.format(path)
        body = []
        while i < len(lines) and lines[i] != end:
            body.append(lines[i])
            i += 1
        i += 1  # skip END marker
        content = "\n".join(body)
        # `cat` output is followed by `echo ""`: exactly one newline to strip.
        if content.endswith("\n"):
            content = content[:-1]
        files[path] = content
    return files


@dataclass
class BundlePlan:
    """Files a restore writes back and removes, files refused because they are outside the allowlist,
    and the diff for the preview.
    """
    write: Dict[str, str] = field(default_factory=dict)     # path -> backup content
    remove: List[str] = field(default_factory=list)          # added after the backup
    rejected: List[str] = field(default_factory=list)        # outside the allowlist
    diff: ConfigDiff = field(default_factory=ConfigDiff)


def plan_bundle(backup_text: str, live_text: str, family: str) -> BundlePlan:
    """Compare backup and live bundles file by file; a path outside the family's allowlist is never
    written, whatever the backup contains.
    """
    backup, live = parse_bundle(backup_text), parse_bundle(live_text)
    plan = BundlePlan()
    for path in sorted(set(backup) | set(live)):
        if not path_allowed(path, family):
            plan.rejected.append(path)
            continue
        b, l = backup.get(path), live.get(path)
        if b == l:
            continue
        section = DiffSection(path)
        if b is None:
            plan.remove.append(path)
            section.title = f"{path} — added after the backup, will be removed"
            section.lines = [DiffLine("-", t) for t in l.split("\n")]
        else:
            plan.write[path] = b
            if l is None:
                section.title = f"{path} — missing now, will be recreated"
                section.lines = [DiffLine("+", t) for t in b.split("\n")]
            else:
                for line in difflib.unified_diff(l.split("\n"), b.split("\n"), lineterm="", n=2):
                    if line.startswith(("---", "+++")):
                        continue
                    if line.startswith("@@"):
                        section.lines.append(DiffLine(" ", line))
                    else:
                        section.lines.append(DiffLine(line[0] if line[0] in "+-" else " ", line[1:]))
        plan.diff.sections.append(section)
    if plan.rejected:
        plan.diff.skipped += [f"{p} (outside the restorable paths for {family})" for p in plan.rejected]
    return plan


def matches(backup_text: str, live_text: str, family: str) -> bool:
    return not plan_bundle(backup_text, live_text, family).diff.sections


# --------------------------------------------------------------------------- #
#  Shell generation (all paths are allowlisted and shell-quoted)              #
# --------------------------------------------------------------------------- #

def _touched(plan: BundlePlan) -> List[str]:
    return sorted(set(plan.write) | set(plan.remove))


def _matches_pattern(paths: List[str], pattern: str) -> bool:
    return any(fnmatch.fnmatchcase(p, pattern) for p in paths)


def validate_commands(plan: BundlePlan, family: str) -> List[str]:
    return commands_for_paths(_touched(plan), family, "validate")


def reload_commands(plan: BundlePlan, family: str) -> List[str]:
    return commands_for_paths(_touched(plan), family, "reload")


def snapshot_command(plan: BundlePlan, workdir: str) -> str:
    """Save the current state of every touched path (content + which existed)."""
    return snapshot_paths_command(_touched(plan), workdir)


# A family path list is module literals, but the snapshot is shell text built
# here: only these characters are allowed in a pattern left for the remote
# shell to expand. Anything else is quoted as a plain path.
_PATH_CHARS = r"[A-Za-z0-9_.+@%/=,:-]"
_GLOB_PATH_RE = re.compile(r"^/" + _PATH_CHARS + r"*(?:[*?]" + _PATH_CHARS + r"*)*$")


def _path_word(path: str) -> str:
    """One shell word for a path list entry.

    Exact paths are quoted. A glob keeps only its wildcard unquoted (the
    literal head is still quoted) so the remote shell expands it: a fully
    quoted glob is a literal name that matches nothing, which is how the
    snapshot used to miss every file the globs cover.
    """
    if any(c in path for c in "*?") and _GLOB_PATH_RE.match(path):
        cut = min(path.index(c) for c in "*?" if c in path)
        return shlex.quote(path[:cut]) + path[cut:]
    return shlex.quote(path)


def snapshot_paths_command(paths: List[str], workdir: str) -> str:
    """Save the current state of every given path (content + which existed).

    Takes a path list rather than a plan so a hardening run can snapshot the
    whole family before it knows which files the checks will touch: its
    commands are generated as the run goes, so the guard cannot be narrower
    than the family.
    """
    q = shlex.quote
    words = " ".join(_path_word(p) for p in sorted(set(paths)))
    return (
        f"mkdir -p {q(workdir)} && chmod 700 {q(workdir)} && : > {q(workdir + '/absent')} && "
        f"{{ rc=0; for f in {words}; do if [ -e \"$f\" ]; then tar -cpf - \"$f\" 2>/dev/null || rc=1; "
        f"else case \"$f\" in *\\**|*\\?*) ;; *) echo \"$f\" >> {q(workdir + '/absent')} ;; "
        f"esac; fi; done; [ \"$rc\" -eq 0 ]; }} > {q(workdir + '/snapshot.tar')}"
    )


def revert_script(plan: BundlePlan, family: str, workdir: str) -> str:
    """Shell that puts every touched path back exactly as snapshotted."""
    return revert_paths_script(_touched(plan), family, workdir)


def revert_paths_script(paths: List[str], family: str, workdir: str) -> str:
    """Shell that puts every snapshotted path back and reloads the service it feeds.

    The exit status is the extraction's (or the reload's, when the extraction
    succeeded): the guard only releases its timer when the files are really
    back, and leaves it armed to retry otherwise.
    """
    q = shlex.quote
    reload = " ; ".join(commands_for_paths(paths, family, "reload")) or "true"
    return (
        f"cd / && tar -xpif {q(workdir + '/snapshot.tar')} 2>/dev/null; rc=$?; "
        f"while read -r f; do [ -n \"$f\" ] && rm -f \"$f\"; done < {q(workdir + '/absent')}; "
        f"{reload}; r=$?; [ \"$rc\" -eq 0 ] && rc=$r; exit \"$rc\""
    )


def commands_for_paths(paths: List[str], family: str, kind: str) -> List[str]:
    """The validate (``kind="validate"``) or reload commands for whichever services the given paths
    feed. A path list rather than a plan, for the same reason as the snapshot.
    """
    return [cmd for _, pattern, cmd in FAMILY_SERVICES[family][kind]
            if _matches_pattern(paths, pattern)]


def write_command(path: str, content: str) -> str:
    """Replace a file's content, keeping owner/mode when it already exists."""
    q = shlex.quote
    b64 = base64.b64encode(content.encode()).decode()
    tmp = f"{path}.ngcorion-restore"
    return (
        f"printf %s {q(b64)} | base64 -d > {q(tmp)} && "
        f"if [ -e {q(path)} ]; then cat {q(tmp)} > {q(path)} && rm -f {q(tmp)}; "
        f"else mv {q(tmp)} {q(path)} && chmod 644 {q(path)}; fi"
    )


def remove_command(path: str) -> str:
    return f"rm -f {shlex.quote(path)}"


def arm_timer_command(workdir: str, minutes: int, revert: str) -> str:
    """Start the dead-man switch; prints its PID. Survives the SSH session."""
    q = shlex.quote
    body = f"sleep {int(minutes) * 60}; {revert}"
    return (
        f"printf %s {q(body)} > {q(workdir + '/revert.sh')} && "
        f"nohup sh {q(workdir + '/revert.sh')} >/dev/null 2>&1 & echo $!"
    )


def disarm_command(pid: Optional[str], workdir: str) -> str:
    q = shlex.quote
    kill = f"kill {int(pid)} 2>/dev/null; pkill -P {int(pid)} 2>/dev/null; " if pid and str(pid).isdigit() else ""
    return f"{kill}rm -rf {q(workdir)}"
