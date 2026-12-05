"""
Linux CIS rule engine, driven by the per-edition control inventories.

Each control in ``inventories/cis_<profile>.py`` names a mechanism (``kind``)
and the parameters that mechanism needs. This module turns those records into
``LinuxCISRule`` objects: the check reads the output the collector stored under
a key derived from the same parameters, so a rule can only ever look at data
that was collected for it.

Rule ids are ``LNX-<PROFILE>-<section>``, where the section is the number the
benchmark document itself uses.

Two benchmark families are encoded for RHEL: the CIS benchmark (``cis``) and the
CIS STIG benchmark (``stig``). They are separate documents with their own
numbering and their own control set, so the selected family picks the inventory
(``inventories_for``) — a STIG control that the CIS document defines identically
is scored through the CIS mechanism, everything else is a review item.
"""
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import inventories as _inventories_pkg  # noqa: F401  (keeps the package importable)
from .inventories import (
    cis_ubuntu_20, cis_ubuntu_22, cis_ubuntu_24, cis_ubuntu_26,
    cis_rhel_8, cis_rhel_9, cis_rhel_10,
    cis_rocky_8, cis_rocky_9, cis_rocky_10,
    cis_oracle_8, cis_oracle_9,
    stig_rhel_8, stig_rhel_9,
)

# profile -> the document that profile is scored against
INVENTORIES = {
    'ubuntu_20': cis_ubuntu_20,
    'ubuntu_22': cis_ubuntu_22,
    'ubuntu_24': cis_ubuntu_24,
    'ubuntu_26': cis_ubuntu_26,
    'rhel_8': cis_rhel_8,
    'rhel_9': cis_rhel_9,
    'rhel_10': cis_rhel_10,
    'rocky_8': cis_rocky_8,
    'rocky_9': cis_rocky_9,
    'rocky_10': cis_rocky_10,
    'oracle_8': cis_oracle_8,
    'oracle_9': cis_oracle_9,
}

# The STIG benchmarks are only written for RHEL releases; a host of another
# distribution has no STIG document here and keeps the CIS rules.
STIG_INVENTORIES = {
    'rhel_8': stig_rhel_8,
    'rhel_9': stig_rhel_9,
}

BENCHMARKS = {'cis': INVENTORIES, 'stig': STIG_INVENTORIES}

BENCHMARK_LABELS = {profile: module.BENCHMARK_LABEL for profile, module in INVENTORIES.items()}

STIG_BENCHMARK_LABELS = {profile: module.BENCHMARK_LABEL
                          for profile, module in STIG_INVENTORIES.items()}


def inventories_for(benchmark: str = 'cis') -> Dict[str, Any]:
    """The inventory family a benchmark names (``cis`` or ``stig``)."""
    return BENCHMARKS.get(benchmark, INVENTORIES)


# Which distributions a profile's document is written for (used by the collector)
DEBIAN_PROFILES = {p for p in INVENTORIES if p.startswith('ubuntu')}

# CIS levels and DISA categories both end up as a severity for the finding.
KIND_SEVERITY = {'L1': 'high', 'L2': 'medium', 'L3': 'low'}


def _strip_designation(title: str) -> str:
    return re.sub(r'\s*\((Automated|Manual|Scored|Not Scored)\)\s*$', '', title).strip()


def _clean(value: Any) -> str:
    """Command output without error markers or trailing noise."""
    text = value if isinstance(value, str) else ''
    if text.startswith('<<ERROR:'):
        return ''
    return text


# --------------------------------------------------------------------------
# parsing helpers
# --------------------------------------------------------------------------

def parse_login_defs(text: str) -> Dict[str, str]:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) >= 2:
            out[parts[0]] = parts[1]
    return out


def parse_sshd(text: str) -> Dict[str, str]:
    """``sshd -T`` output as a setting -> value map."""
    out = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            out[parts[0].lower()] = parts[1].strip()
        elif len(parts) == 1:
            out[parts[0].lower()] = ''
    return out


def parse_kv_file(text: str) -> Dict[str, str]:
    """``key = value`` configuration files (auditd.conf, journald.conf, dnf.conf)."""
    out = {}
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        if not line or '=' not in line:
            continue
        k, v = line.split('=', 1)
        out[k.strip()] = v.strip()
    return out


def parse_stat(text: str) -> List[Tuple[int, str, str, str]]:
    """``stat -Lc '%a %U %G %n'`` lines as (mode, user, group, path)."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            mode = int(parts[0], 8)
        except ValueError:
            continue
        rows.append((mode, parts[1], parts[2], ' '.join(parts[3:])))
    return rows


def _as_int(value: str) -> Optional[int]:
    m = re.search(r'-?\d+', str(value))
    return int(m.group(0)) if m else None


# --------------------------------------------------------------------------
# check builders: one per mechanism
# --------------------------------------------------------------------------

def _check_module(args, data):
    name = args[0]
    cfg = _clean(data.get(f'cis:modprobe:{name}', ''))
    loaded = _clean(data.get('cis:lsmod', ''))
    disabled = re.search(rf'\binstall\s+{re.escape(name)}\s+/bin/(true|false)\b', cfg) or \
        re.search(rf'\bblacklist\s+{re.escape(name)}\b', cfg)
    in_use = re.search(rf'^{re.escape(name.replace("-", "_"))}\b', loaded, re.M)
    return bool(disabled) and not in_use


def _check_sysctl(args, data):
    key, op, target = args
    text = _clean(data.get(f'cis:sysctl:{key}', ''))
    m = re.search(r'=\s*(\S+)', text)
    if not m:
        return False
    raw = m.group(1).strip()
    if op == 'review':
        return False
    try:
        got = int(raw)
    except ValueError:
        got = raw
    if op == 'eq':
        return str(got) == str(target)
    if op == 'ne':
        return str(got) != str(target)
    if op == 'in':
        return str(got) in [str(t) for t in (target or [])]
    if isinstance(got, int):
        if op == 'gte':
            return got >= int(target)
        if op == 'lte':
            return 0 < got <= int(target)
        if op == 'range':
            return int(target[0]) <= got <= int(target[1])
    return False


def _check_sshd(args, data):
    setting, op, target = args
    conf = parse_sshd(_clean(data.get('cis:sshd', '')))
    value = conf.get(setting.lower())
    if value is None:
        return False
    if op == 'no_match':
        return not re.search(target, f"{setting.lower()} {value}", re.I)
    if op == 'nonempty':
        return bool(value.strip())
    if op == 'eq':
        return value.strip().lower() == str(target).strip().lower()
    if op == 'in':
        return value.strip().lower() in [str(t).strip().lower() for t in target]
    if op == 'range':
        iv = _as_int(value)
        return iv is not None and int(target[0]) <= iv <= int(target[1])
    if op == 'gte':
        iv = _as_int(value)
        return iv is not None and iv >= int(target)
    if op == 'lte':
        iv = _as_int(value)
        return iv is not None and 0 < iv <= int(target)
    if op == 'maxstartups':
        parts = [_as_int(p) for p in value.split(':')]
        if len(parts) != 3 or None in parts:
            return False
        return all(p <= t for p, t in zip(parts, target))
    return False


def _check_sshd_pair(args, data):
    first, second = args
    conf = parse_sshd(_clean(data.get('cis:sshd', '')))
    interval = _as_int(conf.get(first.lower(), ''))
    count = _as_int(conf.get(second.lower(), ''))
    if interval is None or count is None:
        return False
    return 1 <= interval <= 900 and 0 < count <= 3


def _check_fileperm(args, data):
    paths, mode, owner, group = args
    key = f'cis:stat:{paths[0]}'
    rows = parse_stat(_clean(data.get(key, '')))
    if not rows:
        return False
    for got_mode, got_user, got_group, _ in rows:
        if mode is not None and got_mode & ~int(mode):
            return False
        if owner and got_user != owner:
            return False
        if group and got_group != group:
            return False
    return True


def _check_mount(args, data):
    mount, option = args
    text = _clean(data.get(f'cis:findmnt:{mount}', ''))
    if not text.strip():
        return False
    if option is None:
        return True
    for line in text.splitlines():
        if not line.strip():
            continue
        cols = line.split()
        opts = cols[-1] if len(cols) > 2 else ''
        if option in [o.strip() for o in opts.split(',')]:
            return True
    return False


def _check_package(args, data):
    name, installed, alternatives = args
    names = [name] + [a for a in alternatives if a and a != name]
    results = [_clean(data.get(f'cis:pkg:{n}', '')) for n in names]
    present = [r for r in results if r and 'not installed' not in r.lower() and
               'is not installed' not in r.lower() and 'no packages' not in r.lower()]
    if installed:
        return bool(present)
    return not present


def _check_service(args, data):
    name, want = args
    text = _clean(data.get(f'cis:svc:{name}', ''))
    if not text.strip():
        return False
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    state = lines[0].lower() if lines else ''
    active = lines[1].lower() if len(lines) > 1 else ''
    if want == ('disabled',):
        return state in ('disabled', 'masked', 'not-found', 'static') and active != 'active'
    ok = True
    if 'enabled' in want:
        ok = ok and state.startswith('enabled')
    if 'active' in want:
        ok = ok and active.startswith('active')
    return ok


def _pam_lines(data):
    text = _clean(data.get('cis:pam', '')) + '\n' + _clean(data.get('cis:pwquality', ''))
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        out.append(line)
    return out


def _check_pam(args, data):
    module, option, value, absent = args
    lines = _pam_lines(data)
    if not module:
        return False
    relevant = [l for l in lines if module in l]
    if not relevant:
        return False
    if not option:
        return True
    if option == 'yescrypt':
        return any(re.search(r'pam_unix\.so.*(yescrypt|sha512)', l) for l in relevant)
    if option == 'group':
        return any(re.search(r'pam_wheel\.so.*group=', l) for l in relevant)
    if absent:
        return not any(re.search(rf'(^|\s){re.escape(option)}(\s|=|$)', l) for l in relevant)
    if value is None:
        return any(re.search(rf'(^|\s){re.escape(option)}(\s|=|$)', l) for l in relevant)
    for line in relevant + [l for l in lines if l.startswith(option)]:
        m = re.search(rf'\b{re.escape(option)}\s*=\s*(\d+)', line)
        if m and value is not None:
            return int(m.group(1)) == int(value)
        if m and value is None:
            return True
    return False


def _audit_text(data):
    return _clean(data.get('cis:audit_rules', '')) + '\n' + _clean(data.get('cis:auditctl', ''))


def _check_audit_rule(args, data):
    kind, first, second = args
    text = _audit_text(data)
    if kind == 'path':
        pattern = rf'-w\s+{re.escape(first)}/?\s+-p\s+{re.escape(second or "")}'
        return bool(re.search(pattern, text))
    if kind == 'syscall':
        if not re.search(rf'-S\s+[^\n]*\b{re.escape(first)}\b', text):
            return False
        return not second or re.search(rf'-k\s+{re.escape(second)}\b', text) is not None
    if kind == 'key':
        return bool(re.search(rf'-k\s+{re.escape(first)}\b', text))
    if kind == 'flag':
        if second is None:
            return bool(re.search(rf'^\s*{re.escape(first)}\b', text, re.M))
        return bool(re.search(rf'^\s*{re.escape(first)}\s+{re.escape(second)}\b', text, re.M))
    return False


def _check_auditd_conf(args, data):
    option, value = args
    conf = parse_kv_file(_clean(data.get('cis:auditd.conf', '')))
    got = conf.get(option)
    if got is None:
        return False
    if value is None:
        return True
    return str(got).lower() == str(value).lower()


def _check_journald(args, data):
    option, value = args
    conf = parse_kv_file(_clean(data.get('cis:journald.conf', '')))
    got = conf.get(option)
    return got is not None and (value is None or str(got).lower() == str(value).lower())


def _check_login_defs(args, data):
    param, op, value = args
    conf = parse_login_defs(_clean(data.get('cis:login.defs', '')))
    raw = conf.get(param)
    if raw is None:
        return False
    iv = _as_int(raw)
    if iv is None:
        return op == 'eq' and str(raw).lower() == str(value).lower()
    if op == 'eq':
        return iv == int(value)
    if op == 'gte':
        return iv >= int(value)
    if op == 'lte':
        return 0 < iv <= int(value)
    return True


def _passwd_rows(data):
    rows = []
    for line in _clean(data.get('cis:passwd', '')).splitlines():
        parts = line.split(':')
        if len(parts) >= 7:
            rows.append(parts)
    return rows


def _group_rows(data):
    rows = []
    for line in _clean(data.get('cis:group', '')).splitlines():
        parts = line.split(':')
        if len(parts) >= 4:
            rows.append(parts)
    return rows


def _shadow_rows(data):
    rows = []
    for line in _clean(data.get('cis:shadow', '')).splitlines():
        parts = line.split(':')
        if len(parts) >= 9:
            rows.append(parts)
    return rows


def _check_accounts(args, data):
    check = args[0]
    passwd = _passwd_rows(data)
    group = _group_rows(data)
    shadow = _shadow_rows(data)
    if check == 'shadowed':
        return all(p[1] == 'x' for p in passwd)
    if check == 'shadow_not_empty':
        return all(s[1] != '' for s in shadow)
    if check == 'groups_exist':
        gids = {g[2] for g in group}
        return all(p[3] in gids for p in passwd)
    if check == 'shadow_group_empty':
        for g in group:
            if g[0] == 'shadow' and g[3].strip():
                return False
        return True
    if check == 'dup_uid':
        uids = [p[2] for p in passwd]
        return len(uids) == len(set(uids))
    if check == 'dup_gid':
        gids = [g[2] for g in group]
        return len(gids) == len(set(gids))
    if check == 'dup_user':
        names = [p[0] for p in passwd]
        return len(names) == len(set(names))
    if check == 'dup_group':
        names = [g[0] for g in group]
        return len(names) == len(set(names))
    if check == 'uid0':
        return [p[0] for p in passwd if p[2] == '0'] == ['root']
    if check == 'gid0':
        return [p[0] for p in passwd if p[3] == '0'] == ['root']
    if check == 'gid0_group':
        return [g[0] for g in group if g[2] == '0'] == ['root']
    if check == 'nologin_shell':
        shells = _clean(data.get('cis:shells', '')).splitlines()
        return not any('nologin' in s for s in shells)
    if check in ('system_shell', 'system_locked'):
        shells = [s.strip() for s in _clean(data.get('cis:shells', '')).splitlines() if s.strip()]
        valid = {s for s in shells if 'nologin' not in s and 'false' not in s}
        ok = True
        for p in passwd:
            name, _, uid, _, _, _, shell = p[:7]
            if name == 'root' or not uid.isdigit() or int(uid) >= 1000:
                continue
            if name in ('halt', 'sync', 'shutdown', 'nfsnobody'):
                continue
            if shell in valid:
                ok = False
        return ok
    if check == 'last_change':
        import datetime
        today = datetime.date.today().toordinal()
        for s in shadow:
            if s[2] and s[2].isdigit() and int(s[2]) > today:
                return False
        return True
    return False


def _check_sudo(args, data):
    check = args[0]
    text = _clean(data.get('cis:sudoers', ''))
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith('#')]
    if check == 'use_pty':
        return any(re.search(r'^Defaults[^#]*\buse_pty\b', l) for l in lines) and \
            not any(re.search(r'^Defaults[^#]*!use_pty\b', l) for l in lines)
    if check == 'logfile':
        return any(re.search(r'^Defaults[^#]*\blogfile\s*=', l) for l in lines)
    if check == 'authenticate':
        return not any(re.search(r'^Defaults[^#]*\b!authenticate\b', l) for l in lines)
    if check == 'pwfeedback':
        return not any(re.search(r'^Defaults[^#]*\bpwfeedback\b', l) for l in lines)
    if check == 'visiblepw':
        return not any(re.search(r'^Defaults[^#]*\bvisiblepw\b', l) for l in lines)
    if check == 'timestamp_type':
        return not any(re.search(r'timestamp_type\s*=\s*global', l) for l in lines)
    if check == 'timestamp_timeout':
        values = [int(m.group(1)) for m in re.finditer(r'timestamp_timeout\s*=\s*(\d+)', text)]
        if not values:
            vtext = _clean(data.get('cis:sudo_V', ''))
            m = re.search(r'Authentication timestamp timeout:\s*([\d.]+)', vtext)
            return bool(m) and float(m.group(1)) <= 15
        return all(0 < v <= 15 for v in values)
    return False


def _check_ufw(args, data):
    direction, expect = args
    text = _clean(data.get('cis:ufw', '')).lower()
    if not text.strip():
        return False
    if expect == 'active':
        return 'status: active' in text
    if expect == 'rules':
        return 'status: active' in text
    m = re.search(rf'(\w+)\s*\({re.escape(direction or "")}\)', text)
    if not m:
        return False
    return m.group(1) == expect


def _check_apparmor(args, data):
    check = args[0]
    text = _clean(data.get('cis:apparmor', '')).lower()
    if not text.strip():
        return False
    if check == 'enabled':
        return 'apparmor module is loaded' in text or 'profiles are loaded' in text
    if check == 'not_disabled':
        return '0 profiles are in complain mode' in text or 'profiles are in complain mode' not in text
    if check == 'enforcing':
        m = re.search(r'(\d+) profiles are in complain mode', text)
        return bool(m) and int(m.group(1)) == 0 and 'profiles are in enforce mode' in text
    return False


def _check_selinux(args, data):
    text = _clean(data.get('cis:selinux', '')).lower()
    return 'enforcing' in text


def _check_crypto_policy(args, data):
    text = _clean(data.get('cis:crypto_policy', '')).strip().upper()
    return text in ('DEFAULT', 'FUTURE', 'FIPS')


def _check_useradd(args, data):
    option, maximum = args
    text = _clean(data.get('cis:useradd', ''))
    m = re.search(rf'{re.escape(option)}\s*=\s*(-?\d+)', text)
    if not m:
        return False
    value = int(m.group(1))
    return value > 0 and (maximum is None or value <= int(maximum))


def _check_shell_timeout(args, data):
    text = _clean(data.get('cis:shell_timeout', ''))
    values = [int(m.group(1)) for m in re.finditer(r'TMOUT\s*=\s*(\d+)', text)]
    return bool(values) and all(0 < v <= 900 for v in values)


def _check_umask(args, data):
    text = _clean(data.get('cis:umask', ''))
    values = [m.group(1) for m in re.finditer(r'umask\s+0*([0-7]{3,4})', text)]
    return bool(values) and all(v in ('027', '077', '0027', '0077') for v in values)


def _check_limits(args, data):
    item, maximum = args
    text = _clean(data.get('cis:limits', ''))
    bad = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].startswith('#'):
            continue
        if parts[1] == 'hard' and parts[2] == item and parts[3].isdigit():
            bad.append(int(parts[3]))
    return bool(bad) and all(v <= int(maximum) for v in bad)


def _check_firewalld(args, data):
    check = args[0]
    if check == 'state':
        return 'running' in _clean(data.get('cis:firewalld.state', '')).lower()
    if check == 'default_zone':
        return bool(_clean(data.get('cis:firewalld.default_zone', '')).strip())
    if check == 'log_denied':
        value = _clean(data.get('cis:firewalld.log_denied', '')).strip().lower()
        return value not in ('', 'off')
    if check == 'backend':
        conf = _clean(data.get('cis:firewalld.conf', ''))
        return not re.search(r'^\s*FirewallBackend\s*=\s*iptables', conf, re.M | re.I)
    return False


def _check_coredump(args, data):
    option, value = args
    conf = parse_kv_file(_clean(data.get('cis:coredump.conf', '')))
    got = conf.get(option)
    if got is None:
        return False
    return value is None or str(got).lower() == str(value).lower()


def _check_dnf(args, data):
    option, value = args
    conf = parse_kv_file(_clean(data.get('cis:dnf.conf', '')))
    got = conf.get(option)
    if got is None:
        return False
    return str(got).lower() in {str(value).lower(), 'true', 'yes'} if value == '1' \
        else str(got).lower() == str(value).lower()


def _check_systemd_unit(args, data):
    unit = args[0]
    text = _clean(data.get(f'cis:systemd:{unit}', ''))
    return 'sulogin' in text.lower()


def _check_kernel_arg(args, data):
    arg = args[0]
    text = _clean(data.get('cis:kernel_args', ''))
    return arg not in text


def _check_service_family(args, data):
    family, want = args
    text = _clean(data.get(f'cis:family:{family}', '')).lower()
    present = [l for l in text.splitlines()
               if l.strip() and 'not installed' not in l and 'no packages found' not in l]
    return not present if want == 'absent' else bool(present)


def _check_wireless(args, data):
    text = _clean(data.get('cis:wireless', '')).lower()
    return 'enabled' not in text


def _check_root_access(args, data):
    text = _clean(data.get('cis:root_passwd', ''))
    return bool(re.search(r'\b(L|P)\b', text))


def _check_banner(args, data):
    path = args[0]
    text = _clean(data.get(f'cis:banner:{path}', ''))
    return not re.search(r'\\[vrm]|\\s|Ubuntu|Debian|Red Hat|Rocky|Oracle', text)


def _check_timesync(args, data):
    daemon = args[0]
    text = _clean(data.get('cis:timesync', '')).lower()
    if daemon == 'chrony':
        return bool(re.search(r'^\s*(server|pool)\s+\S+', text, re.M))
    if daemon == 'timesyncd':
        return bool(re.search(r'^\s*ntp\s*=\s*\S+', text, re.M))
    return bool(re.search(r'systemd-timesyncd.service active: yes|chronyd|\bserver\s+\S+', text))


def _check_rsyslog(args, data):
    text = _clean(data.get('cis:rsyslog', '')).lower()
    if 'remote' in (args[0] or ''):
        return bool(re.search(r'^\s*\*\.\*\s+@@?\S+', text, re.M))
    return bool(text.strip())


def _check_mta(args, data):
    text = _clean(data.get('cis:mta', ''))
    for line in text.splitlines():
        if not re.search(r':(25|465|587)\s', line):
            continue
        if not re.search(r'\b(127\.0\.0\.1|::1|localhost)\b', line):
            return False
    return True


CHECKS: Dict[str, Callable] = {
    'module': _check_module,
    'sysctl': _check_sysctl,
    'sshd': _check_sshd,
    'sshd_pair': _check_sshd_pair,
    'fileperm': _check_fileperm,
    'mount': _check_mount,
    'package': _check_package,
    'service': _check_service,
    'pam': _check_pam,
    'audit_rule': _check_audit_rule,
    'auditd_conf': _check_auditd_conf,
    'journald': _check_journald,
    'login_defs': _check_login_defs,
    'accounts': _check_accounts,
    'sudo': _check_sudo,
    'ufw': _check_ufw,
    'apparmor': _check_apparmor,
    'selinux': _check_selinux,
    'crypto_policy': _check_crypto_policy,
    'useradd_defaults': _check_useradd,
    'shell_timeout': _check_shell_timeout,
    'umask': _check_umask,
    'limits': _check_limits,
    'firewalld': _check_firewalld,
    'coredump': _check_coredump,
    'dnf': _check_dnf,
    'systemd_unit': _check_systemd_unit,
    'kernel_arg': _check_kernel_arg,
    'service_family': _check_service_family,
    'wireless': _check_wireless,
    'root_access': _check_root_access,
    'banner': _check_banner,
    'timesync': _check_timesync,
    'rsyslog': _check_rsyslog,
    'mta': _check_mta,
}


# --------------------------------------------------------------------------
# evidence + remediation text
# --------------------------------------------------------------------------

def _evidence(kind: str, args, data: Dict[str, str]) -> str:
    try:
        if kind == 'module':
            name = args[0]
            return (f"modprobe --showconfig: {_clean(data.get(f'cis:modprobe:{name}', ''))[:400]}\n"
                    f"lsmod: {'loaded' if name.replace('-', '_') in _clean(data.get('cis:lsmod', '')) else 'not loaded'}")
        if kind == 'sysctl':
            return _clean(data.get(f'cis:sysctl:{args[0]}', ''))[:400] or 'not returned'
        if kind in ('sshd', 'sshd_pair'):
            conf = parse_sshd(_clean(data.get('cis:sshd', '')))
            names = [args[0]] if kind == 'sshd' else list(args)
            return '\n'.join(f'{n} {conf.get(n.lower(), "(not set)")}' for n in names)
        if kind == 'fileperm':
            return _clean(data.get(f'cis:stat:{args[0][0]}', ''))[:400] or 'no output'
        if kind == 'mount':
            return _clean(data.get(f'cis:findmnt:{args[0]}', ''))[:300] or f'{args[0]} is not a separate mount'
        if kind == 'package':
            name, _, alternatives = args
            names = [name] + [a for a in alternatives if a and a != name]
            return '\n'.join(f'{n}: {_clean(data.get(f"cis:pkg:{n}", "")).strip()[:80]}' for n in names)
        if kind == 'service':
            return _clean(data.get(f'cis:svc:{args[0]}', ''))[:200] or 'no output'
        if kind == 'pam':
            lines = [l for l in _pam_lines(data) if args[0] and args[0] in l]
            return '\n'.join(lines[:8]) or 'module not found in PAM configuration'
        if kind == 'audit_rule':
            return _audit_text(data)[:500] or 'no audit rules returned'
        if kind == 'auditd_conf':
            return _clean(data.get('cis:auditd.conf', ''))[:300]
        if kind == 'journald':
            return _clean(data.get('cis:journald.conf', ''))[:300]
        if kind == 'login_defs':
            conf = parse_login_defs(_clean(data.get('cis:login.defs', '')))
            return f"{args[0]} {conf.get(args[0], '(not set)')}"
        if kind == 'accounts':
            return (f"/etc/passwd: {len(_passwd_rows(data))} accounts, "
                    f"/etc/group: {len(_group_rows(data))} groups, "
                    f"/etc/shadow: {len(_shadow_rows(data))} entries")
        if kind == 'sudo':
            return _clean(data.get('cis:sudoers', ''))[:400]
        if kind == 'ufw':
            return _clean(data.get('cis:ufw', ''))[:300]
        if kind == 'apparmor':
            return _clean(data.get('cis:apparmor', ''))[:300]
        if kind == 'selinux':
            return _clean(data.get('cis:selinux', ''))[:200]
        if kind == 'crypto_policy':
            return _clean(data.get('cis:crypto_policy', ''))[:100]
        if kind == 'useradd_defaults':
            return _clean(data.get('cis:useradd', ''))[:200]
        if kind == 'shell_timeout':
            return _clean(data.get('cis:shell_timeout', ''))[:200]
        if kind == 'umask':
            return _clean(data.get('cis:umask', ''))[:200]
        if kind == 'limits':
            return _clean(data.get('cis:limits', ''))[:200]
        if kind == 'firewalld':
            return _clean(data.get(f'cis:firewalld.{args[0]}', '') or data.get('cis:firewalld.conf', ''))[:300]
        if kind == 'coredump':
            return _clean(data.get('cis:coredump.conf', ''))[:200]
        if kind == 'dnf':
            return _clean(data.get('cis:dnf.conf', ''))[:200]
        if kind == 'systemd_unit':
            return _clean(data.get(f'cis:systemd:{args[0]}', ''))[:300]
        if kind == 'kernel_arg':
            return _clean(data.get('cis:kernel_args', ''))[:300]
        if kind == 'service_family':
            return _clean(data.get(f'cis:family:{args[0]}', ''))[:300]
        if kind == 'wireless':
            return _clean(data.get('cis:wireless', ''))[:200]
        if kind == 'root_access':
            return _clean(data.get('cis:root_passwd', ''))[:100]
        if kind == 'banner':
            return _clean(data.get(f'cis:banner:{args[0]}', ''))[:300]
        if kind == 'timesync':
            return _clean(data.get('cis:timesync', ''))[:300]
        if kind == 'rsyslog':
            return _clean(data.get('cis:rsyslog', ''))[:300]
        if kind == 'mta':
            return _clean(data.get('cis:mta', ''))[:300]
    except Exception as exc:  # evidence must never break the audit
        return f'evidence unavailable: {exc}'
    return ''


REMEDIATION = {
    'module': 'Add "install {0} /bin/false" and "blacklist {0}" to a file in /etc/modprobe.d/ and unload the module.',
    'sysctl': 'Set {0} = {2} in /etc/sysctl.d/ and run "sysctl --system".',
    'sshd': 'Set {0} in /etc/ssh/sshd_config (above any Include) and restart sshd.',
    'sshd_pair': 'Set {0} and {1} in /etc/ssh/sshd_config and restart sshd.',
    'fileperm': 'Set ownership to {2}:{3} and mode {1} or more restrictive on {0}.',
    'mount': 'Add the {1} option to the {0} entry in /etc/fstab and remount.',
    'package': 'Install the required package with the distribution package manager.',
    'service': 'Enable/disable and start/stop the unit with systemctl as the control requires.',
    'pam': 'Configure the module options in the PAM stack for the distribution.',
    'audit_rule': 'Add the rule to /etc/audit/rules.d/ and run "augenrules --load".',
    'auditd_conf': 'Set the option in /etc/audit/auditd.conf and restart auditd.',
    'journald': 'Set the option in /etc/systemd/journald.conf and restart systemd-journald.',
    'login_defs': 'Set {0} in /etc/login.defs.',
    'accounts': 'Correct the account database as the control describes.',
    'sudo': 'Edit /etc/sudoers with visudo (or a file in /etc/sudoers.d/) as the control describes.',
    'ufw': 'Configure the default policy with "ufw default" and enable ufw.',
    'apparmor': 'Install apparmor-utils, load the profiles and set them to enforce.',
    'selinux': 'Set SELinux to enforcing in /etc/selinux/config and boot with selinux=1.',
    'crypto_policy': 'Run "update-crypto-policies --set DEFAULT".',
    'useradd_defaults': 'Set {0} in /etc/default/useradd (or /etc/login.defs).',
    'shell_timeout': 'Set TMOUT=900 in /etc/profile.d/ and read-only it.',
    'umask': 'Set "umask 027" in /etc/profile.d/ for all users.',
    'limits': 'Set a hard core limit of 0 in /etc/security/limits.conf.',
    'firewalld': 'Configure firewalld with firewall-cmd and make the change permanent.',
    'coredump': 'Set the option in /etc/systemd/coredump.conf and run "systemctl daemon-reexec".',
    'dnf': 'Set the option in /etc/dnf/dnf.conf.',
    'systemd_unit': 'Override the unit so ExecStart invokes sulogin.',
    'kernel_arg': 'Remove the kernel argument from every boot entry.',
    'service_family': 'Remove the packages that provide the service.',
    'wireless': 'Disable the wireless radio and blacklist the wireless modules.',
    'root_access': 'Set a root password or lock the root account.',
    'banner': 'Remove operating system and version information from the banner file.',
    'timesync': 'Configure an authorised time source in the time daemon configuration.',
    'rsyslog': 'Configure the logging rule in /etc/rsyslog.conf and restart rsyslog.',
    'mta': 'Configure the MTA to listen on the loopback interface only.',
    'manual': 'Review the evidence against the control and record the result.',
}


def _remediation(kind: str, args, title: str) -> str:
    template = REMEDIATION.get(kind, REMEDIATION['manual'])
    try:
        if kind == 'module':
            return template.format(args[0])
        if kind == 'sysctl':
            return template.format(args[0], args[1], args[2])
        if kind == 'sshd':
            return template.format(args[0])
        if kind == 'sshd_pair':
            return template.format(args[0], args[1])
        if kind == 'fileperm':
            mode = oct(args[1])[2:] if args[1] is not None else '(current mode)'
            return template.format(args[0][0], mode, args[2], args[3])
        if kind == 'mount':
            return template.format(args[0], args[1] or '(separate partition)')
        if kind == 'login_defs':
            return template.format(args[0])
        if kind == 'useradd_defaults':
            return template.format(args[0])
    except (IndexError, KeyError):
        pass
    return template


def _expected(kind: str, args) -> str:
    if kind == 'sysctl':
        return f'{args[0]} = {args[2]}'
    if kind == 'sshd':
        return f'{args[0]} {args[1]} {args[2]}'
    if kind == 'fileperm':
        return f'{args[0][0]} mode {oct(args[1])[2:] if args[1] is not None else "-"}, owner {args[2]}:{args[3]}'
    if kind == 'mount':
        return f'{args[0]} mounted with {args[1]}' if args[1] else f'{args[0]} on a separate partition'
    if kind == 'login_defs':
        return f'{args[0]} {args[1]} {args[2]}'
    if kind == 'package':
        return f'{args[0]} {"installed" if args[1] else "not installed"}'
    if kind == 'service':
        return f'{args[0]} {" and ".join(args[1])}'
    return ''


# --------------------------------------------------------------------------
# rule assembly
# --------------------------------------------------------------------------

def build_rules_for_profile(profile: str, benchmark: str = 'cis'):
    """Every control of the document this profile is scored against."""
    from .rules import LinuxCISRule  # local import: rules.py imports this module

    module = inventories_for(benchmark).get(profile)
    if module is None:
        return []
    tag = profile.upper().replace('_', '') + ('STIG' if benchmark == 'stig' else '')
    stig_ids = getattr(module, 'STIG_IDS', {})
    rules = []
    for section, level, kind, title, args in module.CONTROLS:
        clean_title = _strip_designation(title)
        manual = kind not in CHECKS
        check_fn = CHECKS.get(kind)
        identifier = stig_ids.get(section)
        hint = f'{identifier} — {clean_title}' if identifier else (
            args[0] if not manual and args else clean_title)
        if manual:
            def _check(data, _p, hint=hint):
                return False
            def _ev(data, _p, hint=hint):
                return f'Manual verification required. {hint}'
        else:
            def _check(data, _p, k=kind, a=args, f=check_fn):
                return bool(f(a, data))
            def _ev(data, _p, k=kind, a=args):
                return _evidence(k, a, data)
        rationale = f'{module.BENCHMARK_LABEL} control {section}.'
        if identifier and identifier != section:
            rationale = f'{module.BENCHMARK_LABEL} control {section} ({identifier}).'
        rules.append(LinuxCISRule(
            id=f'LNX-{tag}-{section}',
            cis_section=section,
            title=clean_title,
            severity=KIND_SEVERITY.get(level, 'medium'),
            level=level,
            rationale=rationale,
            remediation=_remediation(kind, args, clean_title) if not manual else (args[0] or clean_title),
            check=_check,
            evidence=_ev,
            distros=[profile],
            expected_value=_expected(kind, args),
            manual=manual,
            scored=not manual,
        ))
    return rules


def all_section_guidance() -> Dict[str, Tuple[str, str]]:
    """section -> (title, remediation text) across every document."""
    out: Dict[str, Tuple[str, str]] = {}
    for module in INVENTORIES.values():
        for section, level, kind, title, args in module.CONTROLS:
            if section in out:
                continue
            out[section] = (_strip_designation(title),
                            _remediation(kind, args, title) if kind in CHECKS else (args[0] if args else title))
    return out
