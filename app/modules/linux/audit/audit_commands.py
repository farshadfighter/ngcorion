"""
Linux CIS Benchmark audit commands.

The command list is derived from the same per-edition control inventories the
rules are built from, so every rule is guaranteed to find the output it reads
and no command is collected that no rule looks at. Commands are deduplicated
by key: a hundred sshd controls share one ``sshd -T`` run.

Each command includes:
- cmd: The actual command to run
- sudo: Whether sudo is required
- key: Unique identifier for the command output
- section: CIS section reference
- description: What this command checks
"""

from typing import Any, Dict, List, Optional

from .engine import DEBIAN_PROFILES, INVENTORIES, inventories_for

# The distribution families a profile belongs to, for the package-manager split.
_RHEL_PROFILES = {p for p in INVENTORIES if not p.startswith('ubuntu')}


def _profiles_for(distro_id: str, profile: Optional[str], benchmark: str = 'cis') -> List[str]:
    inventory = inventories_for(benchmark)
    if profile:
        from .rules import nearest_profile
        resolved = nearest_profile(profile)
        if benchmark == 'stig' and resolved not in inventory:
            # The STIG documents only exist for some RHEL releases; a host whose own
            # release has none keeps the CIS commands.
            return []
        return [resolved]
    if distro_id in ('ubuntu', 'debian'):
        return [p for p in inventory if p in DEBIAN_PROFILES]
    if distro_id in ('rhel', 'redhat', 'rocky', 'centos', 'oracle', 'almalinux', 'fedora'):
        return [p for p in inventory if p in _RHEL_PROFILES]
    return list(inventory)


def _commands_for(profile: str, debian: bool, benchmark: str = 'cis') -> List[Dict[str, Any]]:
    module = inventories_for(benchmark)[profile]
    out: List[Dict[str, Any]] = []

    def add(cmd: str, key: str, section: str, sudo: bool = False, description: str = '') -> None:
        out.append({"cmd": cmd, "sudo": sudo, "key": key, "section": section,
                    "description": description})

    seen = set()

    def once(key: str, cmd: str, section: str, sudo: bool = False, description: str = '') -> None:
        if key in seen:
            return
        seen.add(key)
        add(cmd, key, section, sudo, description)

    for section, _level, kind, title, args in module.CONTROLS:
        if kind == 'module':
            name = args[0]
            once('cis:lsmod', 'lsmod', '1.1', False, 'Loaded kernel modules')
            add(f"modprobe --showconfig 2>/dev/null | grep -P '\\b(install|blacklist)\\s+{name}\\b'",
                f'cis:modprobe:{name}', section, False, f'Module {name} disable configuration')
        elif kind == 'sysctl':
            key = args[0]
            add(f'sysctl {key} 2>/dev/null', f'cis:sysctl:{key}', section, False, f'Kernel parameter {key}')
        elif kind in ('sshd', 'sshd_pair'):
            once('cis:sshd', 'sshd -T 2>/dev/null', '5.1', True, 'Effective sshd configuration')
        elif kind == 'fileperm':
            paths = args[0]
            key = f'cis:stat:{paths[0]}'
            if any('*' in p for p in paths):
                loop = ' '.join(paths)
                cmd = f"for f in {loop}; do [ -e \"$f\" ] && stat -Lc '%a %U %G %n' -- \"$f\"; done 2>/dev/null"
            else:
                cmd = "stat -Lc '%a %U %G %n' -- " + ' '.join(f'"{p}"' for p in paths) + ' 2>/dev/null'
            add(cmd, key, section, True, f'Ownership and mode of {paths[0]}')
        elif kind == 'mount':
            mount = args[0]
            add(f'findmnt -kn {mount} 2>/dev/null', f'cis:findmnt:{mount}', section, False,
                f'Mount options for {mount}')
        elif kind == 'package':
            name, _installed, alternatives = args
            names = [name] + [a for a in alternatives if a and a != name]
            for pkg in names:
                if debian:
                    cmd = f"dpkg-query -W -f='${{Status}}\\n' {pkg} 2>/dev/null"
                else:
                    cmd = f'rpm -q {pkg} 2>/dev/null'
                add(cmd, f'cis:pkg:{pkg}', section, False, f'Package {pkg}')
        elif kind == 'service':
            name = args[0]
            add(f'systemctl is-enabled {name} 2>&1; systemctl is-active {name} 2>&1',
                f'cis:svc:{name}', section, False, f'State of {name}')
        elif kind == 'pam':
            once('cis:pam', "grep -rsE '^[^#[:space:]]' /etc/pam.d/ 2>/dev/null", '5.3', True,
                 'Active PAM stack lines')
            once('cis:pwquality', 'cat /etc/security/pwquality.conf '
                                  '/etc/security/pwquality.conf.d/*.conf 2>/dev/null', '5.3', False,
                 'Password quality configuration')
        elif kind == 'audit_rule':
            once('cis:audit_rules', 'cat /etc/audit/rules.d/*.rules 2>/dev/null', '6.2', True,
                 'On-disk audit rules')
            once('cis:auditctl', 'auditctl -l 2>/dev/null', '6.2', True, 'Loaded audit rules')
        elif kind == 'auditd_conf':
            once('cis:auditd.conf', 'cat /etc/audit/auditd.conf 2>/dev/null', '6.2', True,
                 'auditd configuration')
        elif kind == 'journald':
            once('cis:journald.conf', 'cat /etc/systemd/journald.conf '
                                      '/etc/systemd/journald.conf.d/*.conf 2>/dev/null', '6.1', False,
                 'journald configuration')
        elif kind == 'login_defs':
            once('cis:login.defs', 'cat /etc/login.defs', '5.4', False, 'login.defs')
        elif kind == 'accounts':
            once('cis:passwd', 'cat /etc/passwd', '5.4', False, 'Local accounts')
            once('cis:group', 'cat /etc/group', '5.4', False, 'Local groups')
            once('cis:shadow', 'cat /etc/shadow', '5.4', True, 'Shadow database')
            once('cis:shells', 'cat /etc/shells', '5.4', False, 'Valid login shells')
        elif kind == 'sudo':
            once('cis:sudoers', 'cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null', '5.2', True,
                 'sudoers configuration')
            once('cis:sudo_V', 'sudo -V 2>/dev/null', '5.2', True, 'sudo build options')
        elif kind == 'ufw':
            once('cis:ufw', 'ufw status verbose 2>/dev/null', '4.1', True, 'ufw status')
        elif kind == 'apparmor':
            once('cis:apparmor', 'apparmor_status 2>/dev/null || aa-status 2>/dev/null', '1.3', True,
                 'AppArmor status')
        elif kind == 'selinux':
            once('cis:selinux', 'getenforce 2>/dev/null; sestatus 2>/dev/null', '1.3', False,
                 'SELinux status')
        elif kind == 'crypto_policy':
            once('cis:crypto_policy', 'update-crypto-policies --show 2>/dev/null', '1.10', False,
                 'System-wide crypto policy')
        elif kind == 'useradd_defaults':
            once('cis:useradd', 'useradd -D 2>/dev/null', '5.4', False, 'useradd defaults')
        elif kind == 'shell_timeout':
            once('cis:shell_timeout', "grep -rsE 'TMOUT' /etc/profile /etc/bash.bashrc "
                                      "/etc/profile.d/ 2>/dev/null", '5.4', False, 'Shell timeout')
        elif kind == 'umask':
            once('cis:umask', "grep -rsE 'umask' /etc/profile /etc/bash.bashrc /etc/profile.d/ "
                              "/etc/login.defs 2>/dev/null", '5.4', False, 'Default umask')
        elif kind == 'limits':
            once('cis:limits', 'cat /etc/security/limits.conf /etc/security/limits.d/*.conf '
                               '2>/dev/null', '1.5', False, 'Resource limits')
        elif kind == 'firewalld':
            check = args[0]
            if check == 'state':
                once('cis:firewalld.state', 'firewall-cmd --state 2>&1', '4.1', True,
                     'firewalld state')
            elif check == 'default_zone':
                once('cis:firewalld.default_zone', 'firewall-cmd --get-default-zone 2>&1', '4.1',
                     True, 'firewalld default zone')
            elif check == 'log_denied':
                once('cis:firewalld.log_denied', 'firewall-cmd --get-log-denied 2>&1', '4.1', True,
                     'firewalld denied-packet logging')
            elif check == 'backend':
                once('cis:firewalld.conf', 'cat /etc/firewalld/firewalld.conf 2>/dev/null', '4.1',
                     True, 'firewalld configuration')
        elif kind == 'coredump':
            once('cis:coredump.conf', 'cat /etc/systemd/coredump.conf '
                                      '/etc/systemd/coredump.conf.d/*.conf 2>/dev/null', '1.5', False,
                 'systemd-coredump configuration')
        elif kind == 'dnf':
            once('cis:dnf.conf', 'cat /etc/dnf/dnf.conf 2>/dev/null', '1.2', False,
                 'DNF configuration')
        elif kind == 'systemd_unit':
            unit = args[0]
            add(f'systemctl show -p ExecStart --value {unit}.service 2>/dev/null',
                f'cis:systemd:{unit}', section, False, f'{unit}.service ExecStart')
        elif kind == 'kernel_arg':
            once('cis:kernel_args', 'cat /proc/cmdline 2>/dev/null; grubby --info=ALL 2>/dev/null',
                 '1.4', True, 'Kernel command line and boot entries')
        elif kind == 'service_family':
            family = args[0]
            if family == 'web':
                pkgs = 'apache2 nginx lighttpd' if debian else 'httpd nginx lighttpd'
            elif family == 'xwindow':
                pkgs = 'xserver-xorg' if debian else 'xorg-x11-server-common'
            else:
                pkgs = 'gdm3' if debian else 'gdm'
            if debian:
                cmd = f"dpkg-query -W -f='${{Status}}\\n' {pkgs} 2>/dev/null"
            else:
                cmd = f'rpm -q {pkgs} 2>/dev/null'
            add(cmd, f'cis:family:{family}', section, False, f'{family} service packages')
        elif kind == 'wireless':
            once('cis:wireless', 'nmcli radio all 2>/dev/null; rfkill list 2>/dev/null', '3.1',
                 False, 'Wireless interfaces')
        elif kind == 'root_access':
            once('cis:root_passwd', 'passwd -S root 2>/dev/null', '5.4', True, 'Root account status')
        elif kind == 'banner':
            path = args[0]
            add(f'cat {path} 2>/dev/null', f'cis:banner:{path}', section, False, f'Contents of {path}')
        elif kind == 'timesync':
            once('cis:timesync', 'timedatectl 2>/dev/null; cat /etc/systemd/timesyncd.conf 2>/dev/null; '
                                 'cat /etc/chrony/chrony.conf /etc/chrony.conf 2>/dev/null', '2.3',
                 False, 'Time synchronization configuration')
        elif kind == 'rsyslog':
            once('cis:rsyslog', 'cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null', '6.1',
                 False, 'rsyslog configuration')
        elif kind == 'mta':
            once('cis:mta', 'ss -plntu 2>/dev/null', '2.1', True, 'Listening sockets')

    return out


def get_linux_audit_commands(distro_id: str = "ubuntu", profile: Optional[str] = None,
                             benchmark: str = "cis") -> List[Dict[str, Any]]:
    """
    Get the audit commands a Linux host needs for its benchmark document.

    Args:
        distro_id: Distribution ID (ubuntu, rocky, rhel, centos, oracle)
        profile: Distribution profile (ubuntu_22, rhel_9, ...). When omitted, the
            union of every profile of the same family is collected, so the call
            works before the exact release is known.
        benchmark: ``cis`` (default) or ``stig``; the commands follow the controls
            of the selected document, so nothing is collected that no rule reads.

    Returns:
        List of command dictionaries, deduplicated by key.
    """
    profiles = _profiles_for(distro_id, profile, benchmark)
    debian = distro_id in ('ubuntu', 'debian')
    commands: List[Dict[str, Any]] = []
    seen = set()
    for p in profiles:
        for cmd in _commands_for(p, debian, benchmark):
            if cmd['key'] in seen:
                continue
            seen.add(cmd['key'])
            commands.append(cmd)
    return commands


def get_quick_audit_commands(distro_id: str = "ubuntu") -> List[Dict[str, Any]]:
    """
    Get a reduced set of essential audit commands for quick checks.

    Args:
        distro_id: Distribution ID

    Returns:
        List of essential command dictionaries
    """
    is_debian = distro_id in ("ubuntu", "debian")

    commands = [
        # Distro info
        {"cmd": "cat /etc/os-release", "sudo": False, "key": "os_release", "section": "info"},
        {"cmd": "uname -a", "sudo": False, "key": "uname", "section": "info"},

        # Critical security settings
        {"cmd": "sysctl kernel.randomize_va_space", "sudo": False, "key": "aslr", "section": "1.5.1"},
        {"cmd": "cat /etc/ssh/sshd_config | grep -v '^#' | grep -v '^$'", "sudo": True, "key": "sshd_config", "section": "5.2"},
        {"cmd": "cat /etc/login.defs | grep -E 'PASS_|UMASK'", "sudo": False, "key": "login_defs", "section": "5.4"},

        # Services
        {"cmd": "systemctl list-unit-files --state=enabled --type=service", "sudo": False, "key": "enabled_services", "section": "2"},

        # Firewall
        {"cmd": "ufw status verbose 2>/dev/null || firewall-cmd --state 2>/dev/null || echo 'no firewall'", "sudo": True, "key": "firewall", "section": "3.4"},

        # Logging
        {"cmd": "systemctl is-enabled auditd rsyslog 2>/dev/null", "sudo": False, "key": "logging_services", "section": "4"},

        # User accounts
        {"cmd": "awk -F: '($3 == 0) { print $1 }' /etc/passwd", "sudo": False, "key": "root_accounts", "section": "6.2.1"},
    ]

    # MAC framework
    if is_debian:
        commands.append({"cmd": "aa-status 2>/dev/null || echo 'apparmor not running'", "sudo": True, "key": "mac_status", "section": "1.3"})
    else:
        commands.append({"cmd": "getenforce 2>/dev/null || echo 'selinux unknown'", "sudo": False, "key": "mac_status", "section": "1.3"})

    return commands
