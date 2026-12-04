"""
Hardening templates generated from the control inventories.

Only mechanisms whose remediation is unambiguous are generated here; the rest
are registered as manual-only templates that carry the benchmark's own guidance,
so every control has a hardening state without inventing a fix that could damage
a host (repartitioning, PAM stack surgery, bootloader passwords and similar).

Commands are built from validated tokens only (sysctl keys, module names, paths,
package names, service units), never from free text in the PDF. Every verify
command prints PASS or FAIL, which is what the hardening executor records.
"""
import re
from typing import List

from app.modules.linux.audit.engine import INVENTORIES

from .command_templates import LinuxHardeningTemplate


def _debian(profile: str) -> bool:
    return profile.startswith('ubuntu')


def _octal(mode) -> str:
    return format(int(mode), '04o')


def _pf(expr: str) -> str:
    """A verify command that prints PASS or FAIL."""
    return f'{expr} && echo PASS || echo FAIL'


def _sysctl_template(check_id, args, profile):
    key, op, value = args
    if value is None or isinstance(value, (list, tuple)) or op not in ('eq', 'gte', 'lte'):
        return None
    conf = f'/etc/sysctl.d/60-cis-{key}.conf'
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set {key} = {value}',
        commands=[
            f"printf '%s\\n' '{key} = {value}' > {conf}",
            f'sysctl -w {key}={value}',
        ],
        verify_commands=[_pf(f'[ "$(sysctl -n {key} 2>/dev/null)" = "{value}" ]')],
    )


def _module_template(check_id, args, profile):
    name = args[0]
    conf = f'/etc/modprobe.d/{name}.conf'
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Disable the {name} kernel module',
        commands=[
            f"printf '%s\\n' 'install {name} /bin/false' 'blacklist {name}' > {conf}",
            f'modprobe -r {name} 2>/dev/null || true',
        ],
        verify_commands=[_pf(f"modprobe --showconfig 2>/dev/null | grep -qP '\\b(install|blacklist)\\s+{name}\\b'"),
                         _pf(f'! lsmod 2>/dev/null | grep -q "^{name.replace("-", "_")} "')],
    )


def _sshd_template(check_id, args, profile):
    setting, op, value = args
    if op == 'eq' and value is not None:
        target = str(value)
    elif op == 'lte' and value is not None:
        target = str(value)
    elif op == 'range' and value:
        target = str(value[-1])
    elif op == 'in' and value:
        target = str(value[0])
    elif op == 'maxstartups' and value:
        target = ':'.join(str(v) for v in value)
    else:
        return None
    value = target
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set {setting} {value} in sshd_config',
        commands=[
            f"sed -i -E '/^[[:space:]]*#?[[:space:]]*{setting}[[:space:]]+/d' /etc/ssh/sshd_config",
            f"printf '%s\\n' '{setting} {value}' >> /etc/ssh/sshd_config",
            'sshd -t',
        ],
        verify_commands=[_pf(f'sshd -T 2>/dev/null | grep -qiE "^{setting.lower()}[[:space:]]+{value}$"')],
        requires_service_restart='sshd',
    )


def _fileperm_template(check_id, args, profile):
    paths, mode, owner, group = args
    targets = ' '.join(f'"{p}"' for p in paths)
    commands = []
    if owner or group:
        commands.append(f'chown {owner or "root"}:{group or "root"} -- {targets} 2>/dev/null || true')
    if mode is not None:
        commands.append(f'chmod {_octal(mode)} -- {targets} 2>/dev/null || true')
    if not commands:
        return None
    wanted = f'{_octal(mode) if mode is not None else ""} {owner or "root"} {group or "root"}'.strip()
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Restrict ownership and mode of {paths[0]}',
        commands=commands,
        verify_commands=[_pf(f"[ \"$(stat -Lc '%a %U %G' -- {targets} 2>/dev/null | sort -u)\" = "
                             f"\"{wanted}\" ]")],
    )


def _package_template(check_id, args, profile):
    name, installed, alternatives = args
    pkg = name
    if _debian(profile):
        cmd = (f'DEBIAN_FRONTEND=noninteractive apt-get install -y {pkg}' if installed
               else f'DEBIAN_FRONTEND=noninteractive apt-get purge -y {pkg}')
        verify = _pf(f"dpkg-query -W -f='${{Status}}' {pkg} 2>/dev/null | grep -q 'install ok installed'")
        if not installed:
            verify = _pf(f"! dpkg-query -W -f='${{Status}}' {pkg} 2>/dev/null | grep -q 'install ok installed'")
    else:
        cmd = f'dnf install -y {pkg}' if installed else f'dnf remove -y {pkg}'
        verify = _pf(f'rpm -q {pkg} >/dev/null 2>&1') if installed else _pf(f'! rpm -q {pkg} >/dev/null 2>&1')
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'{"Install" if installed else "Remove"} {pkg}',
        commands=[cmd],
        verify_commands=[verify],
    )


def _service_template(check_id, args, profile):
    name, want = args
    if want == ('disabled',):
        commands = [f'systemctl disable --now {name} 2>/dev/null || true']
        description = f'Disable {name}'
        verify = _pf(f'systemctl is-enabled {name} 2>/dev/null | grep -qE "^(disabled|masked|not-found|static)$"')
    else:
        commands = [f'systemctl unmask {name} 2>/dev/null || true',
                    f'systemctl enable --now {name}']
        description = f'Enable and start {name}'
        verify = _pf(f'systemctl is-enabled {name} 2>/dev/null | grep -q "^enabled"')
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=description,
        commands=commands,
        verify_commands=[verify],
    )


def _login_defs_template(check_id, args, profile):
    param, op, value = args
    if value is None or op not in ('eq', 'gte', 'lte'):
        return None
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set {param} to {value} in login.defs',
        commands=[
            f"sed -i -E 's/^[[:space:]]*#?[[:space:]]*{param}[[:space:]]+.*/{param} {value}/' /etc/login.defs",
            f"grep -qE '^[[:space:]]*{param}[[:space:]]' /etc/login.defs || "
            f"printf '%s\\n' '{param} {value}' >> /etc/login.defs",
        ],
        verify_commands=[_pf(f"grep -qE '^[[:space:]]*{param}[[:space:]]+{value}([[:space:]]|$)' /etc/login.defs")],
    )


def _audit_rule_template(check_id, args, profile):
    kind, first, second = args
    if kind == 'path':
        rule = f'-w {first} -p {second or "wa"} -k cis'
    elif kind == 'syscall':
        rule = f'-a always,exit -F arch=b64 -S {first} -k {second or "cis"}'
    elif kind == 'key':
        return None
    elif kind == 'flag':
        if first != '-e' or str(second) != '2':
            return None
        rule = '-e 2'
    else:
        return None
    section = check_id.rsplit('-', 1)[-1]
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Add the audit rule',
        commands=[
            f"printf '%s\\n' '{rule}' > /etc/audit/rules.d/50-cis-{section}.rules",
            'augenrules --load 2>/dev/null || true',
        ],
        verify_commands=[_pf(f"grep -qF '{rule}' /etc/audit/rules.d/*.rules 2>/dev/null")],
    )


def _kv_template(path, check_id, args, service=None):
    option, value = args
    if value is None:
        return None
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set {option} = {value}',
        commands=[
            f"sed -i -E '/^[[:space:]]*#?[[:space:]]*{option}[[:space:]]*=/d' {path}",
            f"printf '%s\\n' '{option} = {value}' >> {path}",
        ],
        verify_commands=[_pf(f"grep -qE '^[[:space:]]*{option}[[:space:]]*=[[:space:]]*{value}([[:space:]]|$)' {path}")],
        requires_service_restart=service,
    )


def _limits_template(check_id, args, profile):
    item, maximum = args
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set a hard {item} limit of {maximum}',
        commands=[f"printf '%s\\n' '* hard {item} {maximum}' > /etc/security/limits.d/60-cis-{item}.conf"],
        verify_commands=[_pf(f"grep -qE '^\\*[[:space:]]+hard[[:space:]]+{item}[[:space:]]+{maximum}' "
                             f'/etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null')],
    )


def _umask_template(check_id, args, profile):
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Set the default umask to 027',
        commands=["printf '%s\\n' 'umask 027' > /etc/profile.d/50-cis-umask.sh",
                  'chmod 0644 /etc/profile.d/50-cis-umask.sh'],
        verify_commands=[_pf("grep -rqE '^[[:space:]]*umask[[:space:]]+0?27' /etc/profile.d/ 2>/dev/null")],
    )


def _kernel_arg_template(check_id, args, profile):
    return None  # boot entries need per-host judgement


def _mount_template(check_id, args, profile):
    mount, option = args
    if option is None:
        return None
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Add the {option} option to {mount}',
        commands=[
            f"sed -i -E '/^[^#][[:space:]]+{re.escape(mount)}[[:space:]]+/ "
            f"{{/^([^#]*[[:space:]]){option}([,[:space:]]|$)/! s/^([^#]*[[:space:]][^[:space:]]+)([[:space:]]+)/\\\\1,\\2/}}' /etc/fstab",
            f'mount -o remount {mount} 2>/dev/null || true',
        ],
        verify_commands=[_pf(f'findmnt -kn {mount} | grep -qw {option}')],
    )


def _useradd_template(check_id, args, profile):
    option, maximum = args
    if maximum is None:
        return None
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set {option} to {maximum} in /etc/default/useradd',
        commands=[
            f"sed -i -E '/^[[:space:]]*{option}[[:space:]]*=/d' /etc/default/useradd",
            f"printf '%s\\n' '{option}={maximum}' >> /etc/default/useradd",
        ],
        verify_commands=[_pf(f"useradd -D 2>/dev/null | grep -q '^{option}={maximum}$'")],
    )


def _shell_timeout_template(check_id, args, profile):
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Set the default shell timeout to 900 seconds',
        commands=["printf '%s\\n' 'TMOUT=900' 'readonly TMOUT' 'export TMOUT' > /etc/profile.d/60-cis-tmout.sh",
                  'chmod 0644 /etc/profile.d/60-cis-tmout.sh'],
        verify_commands=[_pf("grep -rqE '^[[:space:]]*TMOUT=900' /etc/profile.d/ 2>/dev/null")],
    )


def _crypto_policy_template(check_id, args, profile):
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Set the system-wide crypto policy to DEFAULT',
        commands=['update-crypto-policies --set DEFAULT'],
        verify_commands=[_pf('[ "$(update-crypto-policies --show 2>/dev/null)" = "DEFAULT" ]')],
    )


def _ufw_template(check_id, args, profile):
    direction, expect = args
    if direction is None:
        return None
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Set the ufw {direction} default to {expect}',
        commands=[f'ufw default {expect} {direction}', 'ufw --force enable'],
        verify_commands=[_pf(f"ufw status verbose 2>/dev/null | grep -qiE '^Default: {expect} \\({direction}\\)'")],
    )


def _apparmor_template(check_id, args, profile):
    check = args[0]
    if check != 'enforcing':
        return None
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Set every AppArmor profile to enforce',
        commands=['systemctl enable --now apparmor 2>/dev/null || true',
                  'aa-enforce /etc/apparmor.d/* 2>/dev/null || true'],
        verify_commands=[_pf("apparmor_status 2>/dev/null | grep -q '0 profiles are in complain mode'")],
    )


def _selinux_template(check_id, args, profile):
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Set SELinux to enforcing',
        commands=["sed -i -E 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config"],
        verify_commands=[_pf('[ "$(getenforce 2>/dev/null)" = "Enforcing" ]')],
    )


_SUDO_FIX = {
    'use_pty': ('Defaults use_pty', r'^Defaults[^#]*use_pty'),
    'logfile': ('Defaults logfile=/var/log/sudo.log', r'^Defaults[^#]*logfile'),
    'authenticate': (None, r'^Defaults[^#]*!authenticate'),
    'pwfeedback': (None, r'^Defaults[^#]*pwfeedback'),
    'visiblepw': (None, r'^Defaults[^#]*visiblepw'),
    'timestamp_type': (None, r'timestamp_type\s*=\s*global'),
    'timestamp_timeout': ('Defaults timestamp_timeout=15', r'timestamp_timeout\s*='),
}


def _sudo_template(check_id, args, profile):
    check = args[0]
    entry = _SUDO_FIX.get(check)
    if entry is None:
        return None
    line, pattern = entry
    commands = [f"sed -i -E '\\#{pattern}#d' /etc/sudoers /etc/sudoers.d/* 2>/dev/null || true"]
    if line:
        commands.append(f"printf '%s\\n' '{line}' >> /etc/sudoers.d/99-cis")
        commands.append('chmod 0440 /etc/sudoers.d/99-cis')
    commands.append('visudo -c >/dev/null')
    if line:
        verify = _pf(f"grep -rqE '{pattern}' /etc/sudoers /etc/sudoers.d/ 2>/dev/null")
    else:
        verify = _pf(f"! grep -rqE '{pattern}' /etc/sudoers /etc/sudoers.d/ 2>/dev/null")
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Configure sudo {check}',
        commands=commands,
        verify_commands=[verify],
    )


def _wireless_template(check_id, args, profile):
    return LinuxHardeningTemplate(
        check_id=check_id,
        description='Disable the wireless radio and its kernel modules',
        commands=[
            "printf '%s\\n' 'install cfg80211 /bin/false' 'install mac80211 /bin/false' > /etc/modprobe.d/wireless.conf",
            'rfkill block wifi 2>/dev/null || true',
        ],
        verify_commands=[_pf('! nmcli radio wifi 2>/dev/null | grep -qw enabled')],
    )


def _family_template(check_id, args, profile):
    family, want = args
    if want != 'absent':
        return None
    if family == 'web':
        pkgs = ['apache2', 'nginx', 'lighttpd'] if _debian(profile) else ['httpd', 'nginx', 'lighttpd']
    elif family == 'xwindow':
        pkgs = ['xserver-xorg'] if _debian(profile) else ['xorg-x11-server-common']
    else:
        pkgs = ['gdm3'] if _debian(profile) else ['gdm']
    if _debian(profile):
        cmd = f'DEBIAN_FRONTEND=noninteractive apt-get purge -y {" ".join(pkgs)} 2>/dev/null || true'
        verify = _pf(' && '.join(f"! dpkg-query -W -f='${{Status}}' {p} 2>/dev/null | grep -q 'install ok installed'"
                                 for p in pkgs))
    else:
        cmd = f'dnf remove -y {" ".join(pkgs)} 2>/dev/null || true'
        verify = _pf(' && '.join(f'! rpm -q {p} >/dev/null 2>&1' for p in pkgs))
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Remove the {family} packages',
        commands=[cmd],
        verify_commands=[verify],
    )


def _firewalld_template(check_id, args, profile):
    check = args[0]
    if check == 'default_zone':
        return LinuxHardeningTemplate(
            check_id=check_id, description='Set the firewalld default zone to drop',
            commands=['firewall-cmd --set-default-zone=drop'],
            verify_commands=[_pf('[ "$(firewall-cmd --get-default-zone 2>/dev/null)" = "drop" ]')])
    if check == 'log_denied':
        return LinuxHardeningTemplate(
            check_id=check_id, description='Log denied packets in firewalld',
            commands=['firewall-cmd --set-log-denied=all'],
            verify_commands=[_pf('[ "$(firewall-cmd --get-log-denied 2>/dev/null)" != "off" ]')])
    return None


def _systemd_unit_template(check_id, args, profile):
    unit = args[0]
    return LinuxHardeningTemplate(
        check_id=check_id,
        description=f'Require authentication for {unit} mode',
        commands=[
            f'mkdir -p /etc/systemd/system/{unit}.service.d',
            f"printf '%s\\n' '[Service]' 'ExecStart=' "
            f"'ExecStart=-/usr/lib/systemd/systemd-sulogin-shell {unit}' "
            f'> /etc/systemd/system/{unit}.service.d/50-cis.conf',
            'systemctl daemon-reload',
        ],
        verify_commands=[_pf(f'systemctl show -p ExecStart --value {unit}.service | grep -q sulogin')],
    )


def _accounts_template(check_id, args, profile):
    check = args[0]
    if check == 'shadowed':
        return LinuxHardeningTemplate(
            check_id=check_id, description='Move passwords into /etc/shadow',
            commands=['pwconv'],
            verify_commands=[_pf("! awk -F: '$2 != \"x\"' /etc/passwd | grep -q .")])
    if check == 'shadow_group_empty':
        return LinuxHardeningTemplate(
            check_id=check_id, description='Remove every member from the shadow group',
            commands=['for u in $(getent group shadow | cut -d: -f4 | tr "," " "); do '
                      '[ -n "$u" ] && gpasswd -d "$u" shadow; done'],
            verify_commands=[_pf('[ -z "$(getent group shadow | cut -d: -f4)" ]')])
    return None


_PWQUALITY_OPTS = {'difok', 'minlen', 'maxrepeat', 'maxsequence', 'dictcheck', 'enforcing',
                   'remember', 'usercheck', 'retry', 'gecoscheck'}
_FAILLOCK_OPTS = {'deny', 'unlock_time', 'even_deny_root', 'fail_interval', 'root_unlock_time'}


def _pam_template(check_id, args, profile):
    module, option, value, absent = args
    if option in _PWQUALITY_OPTS and value is not None and not absent:
        path = '/etc/security/pwquality.conf'
        return LinuxHardeningTemplate(
            check_id=check_id,
            description=f'Set {option} = {value} for pam_pwquality',
            commands=[
                f"sed -i -E '/^[[:space:]]*#?[[:space:]]*{option}[[:space:]]*=/d' {path}",
                f"printf '%s\\n' '{option} = {value}' >> {path}",
            ],
            verify_commands=[_pf(f"grep -qE '^[[:space:]]*{option}[[:space:]]*=[[:space:]]*{value}([[:space:]]|$)' {path}")],
        )
    if option in _FAILLOCK_OPTS and not absent:
        path = '/etc/security/faillock.conf'
        if option == 'even_deny_root':
            line = 'even_deny_root'
            pattern = r'^[[:space:]]*even_deny_root'
        elif value is None:
            return None
        else:
            line = f'{option} = {value}'
            pattern = f'^[[:space:]]*{option}[[:space:]]*=[[:space:]]*{value}'
        return LinuxHardeningTemplate(
            check_id=check_id,
            description=f'Configure pam_faillock {option}',
            commands=[
                f"sed -i -E '/^[[:space:]]*#?[[:space:]]*{option}[[:space:]]*(=|$)/d' {path}",
                f"printf '%s\\n' '{line}' >> {path}",
            ],
            verify_commands=[_pf(f"grep -qE '{pattern}([[:space:]]|$)' {path}")],
        )
    return None


GENERATORS = {
    'sysctl': _sysctl_template,
    'module': _module_template,
    'sshd': _sshd_template,
    'fileperm': _fileperm_template,
    'package': _package_template,
    'service': _service_template,
    'login_defs': _login_defs_template,
    'audit_rule': _audit_rule_template,
    'auditd_conf': lambda cid, args, p: _kv_template('/etc/audit/auditd.conf', cid, args, 'auditd'),
    'journald': lambda cid, args, p: _kv_template('/etc/systemd/journald.conf', cid, args,
                                                  'systemd-journald'),
    'coredump': lambda cid, args, p: _kv_template('/etc/systemd/coredump.conf', cid, args, None),
    'dnf': lambda cid, args, p: _kv_template('/etc/dnf/dnf.conf', cid, args, None),
    'limits': _limits_template,
    'umask': _umask_template,
    'kernel_arg': _kernel_arg_template,
    'mount': _mount_template,
    'useradd_defaults': _useradd_template,
    'shell_timeout': _shell_timeout_template,
    'crypto_policy': _crypto_policy_template,
    'ufw': _ufw_template,
    'apparmor': _apparmor_template,
    'selinux': _selinux_template,
    'sudo': _sudo_template,
    'wireless': _wireless_template,
    'service_family': _family_template,
    'firewalld': _firewalld_template,
    'systemd_unit': _systemd_unit_template,
    'accounts': _accounts_template,
    'pam': _pam_template,
}


def build_generated_templates() -> List[LinuxHardeningTemplate]:
    """One hardening state per control of every supported Linux document."""
    out: List[LinuxHardeningTemplate] = []
    for profile, module in INVENTORIES.items():
        for section, level, kind, title, args in module.CONTROLS:
            check_id = f'LNX-{profile.upper().replace("_", "")}-{section}'
            generator = GENERATORS.get(kind)
            template = generator(check_id, args, profile) if generator else None
            if template is not None:
                template.distros = [profile]
                out.append(template)
                continue
            out.append(LinuxHardeningTemplate(
                check_id=check_id,
                description=title,
                commands=[],
                distros=[profile],
                manual_only=True,
                manual_guidance=(
                    args[0] if kind == 'manual' and args and args[0]
                    else f'Apply the remediation described for CIS {section} in '
                         f'{module.BENCHMARK_LABEL} by hand, then re-run the audit.'
                ),
            ))
    return out
