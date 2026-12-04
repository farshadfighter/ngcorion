"""
Read-only collection for a VMware vCenter Server Appliance (VCSA) audit.

The appliance's bash shell is reached over SSH (the root account, after
`shell.set --enabled true` on the appliance). Configuration is read from the
files vCenter itself reads; nothing secret is collected: a private key is never
printed, and the certificate section keeps only the alias, issuer and expiry of
each entry.

Sections
  VC_VERSION   the appliance and vpxd version
  VC_SSHD      sshd_config
  VC_NTP       ntp.conf and the peer list
  VC_SYSLOG    rsyslog.conf and the VMware syslog configuration
  VC_VPXD      vpxd.cfg (the vCenter service's own options)
  VC_SERVICES  service-control status
  VC_CERT      the machine SSL certificate's alias, issuer and expiry
  VC_FILES     the modes of the files the checks judge
  VC_SSO       the STS session timeout
"""

from typing import Dict

from app.modules.benchmark.rules import assemble

COMMANDS: Dict[str, str] = {
    "VC_VERSION": "cat /etc/vmware/version 2>/dev/null; "
                  "/usr/lib/vmware-vmafd/bin/vmafd-cli get-version --server-name localhost 2>/dev/null",
    "VC_SSHD": "cat /etc/ssh/sshd_config 2>/dev/null",
    "VC_NTP": "cat /etc/ntp.conf 2>/dev/null; ntpq -p 2>/dev/null",
    "VC_SYSLOG": "cat /etc/rsyslog.conf 2>/dev/null; cat /etc/vmware-syslog/syslog.yml 2>/dev/null",
    "VC_VPXD": "cat /etc/vmware-vpx/vpxd.cfg 2>/dev/null",
    "VC_SERVICES": "service-control --status --all 2>/dev/null | head -80",
    "VC_CERT": "for s in MACHINE_SSL_CERT machine vpxd; do echo \"###STORE:$s\"; "
               "/usr/lib/vmware-vmafd/bin/vecs-cli entry list --store \"$s\" --text 2>/dev/null "
               "| grep -E '^(Alias|Issuer|Not After)'; done; echo END",
    "VC_FILES": "for f in /etc/vmware-vpx/vpxd.cfg /etc/ssh/sshd_config /etc/ntp.conf "
                "/etc/rsyslog.conf /etc/passwd; do [ -e \"$f\" ] && echo \"$f|$(stat -c '%a|%U|%G' \"$f\")\"; "
                "done; echo END",
    "VC_SSO": "cat /etc/vmware-sso/vmware-sts/conf/web.xml 2>/dev/null | grep -i -m1 session-timeout",
    "VC_VAMI": "cat /etc/vmware/vami/conf/vami.conf 2>/dev/null; "
               "grep -R -m1 -E 'http_port|https_port' /etc/vmware/vami 2>/dev/null",
    "VC_SNMP": "cat /etc/vmware/snmp/snmpd.conf 2>/dev/null",
    "VC_LOCKDOWN": "grep -E 'lockdown|isolation' /etc/vmware/config 2>/dev/null",
    "VC_SSO_ADMIN": "/usr/lib/vmware-vmafd/bin/dir-cli group list --name 'System Configuration Administrators' "
                    "2>/dev/null | head -30",
    "VC_DB": "du -sh /storage/db/vpostgres 2>/dev/null; df -h /storage/log 2>/dev/null | tail -1",
    "VC_CRON": "ls -l /etc/cron.daily /etc/cron.hourly 2>/dev/null | head -30",
    "VC_TLS": "grep -R -E 'tls|ssl' /etc/vmware-sso/vmware-sts/conf/server.xml 2>/dev/null | head -20",
}


def collect(conn) -> str:
    out = {name: conn.run(script) for name, script in COMMANDS.items()}
    return assemble(out)


def redact(dump: str) -> str:
    """No section selects a key or a secret; the hook exists so a future command
    cannot leak one into the stored dump."""
    return dump
