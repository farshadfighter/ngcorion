"""
VMware ESXi remediation with esxcli and vim-cmd.

Advanced settings are set with `esxcli system settings advanced set` and
verified by reading them back. SSH itself (3.1) and lockdown mode (3.20) are
left to the operator: this module works over SSH, and lockdown mode is
managed from vCenter. VM settings (section 7) are written to the .vmx on the
datastore and read back from the same file.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from . import rules as R
from . import vmx

TEMPLATES = TemplateSet()
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVERS", input_type="text", label="NTP servers",
    description="Comma-separated NTP servers (host names or addresses).", required=True,
    validation=r"[A-Za-z0-9.:-]+(,[A-Za-z0-9.:-]+)*", placeholder="ntp1.corp.example.com,ntp2.corp.example.com"))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Remote syslog collector",
    description="Collector URL: ssl://host:1514, tcp://host:514 or udp://host:514.", required=True,
    validation=r"(udp|tcp|ssl)://[A-Za-z0-9.:\[\]-]+", placeholder="ssl://syslog.corp.example.com:1514"))
TEMPLATES.param(ParamMeta(
    name="BANNER_TEXT", input_type="text", label="Login banner text",
    description="Warning shown on the DCUI and before SSH login.", required=True,
    validation=r"[A-Za-z0-9 .,:()/-]{10,400}", placeholder="Authorized use only. Activity is monitored."))
TEMPLATES.param(ParamMeta(
    name="LOG_DIR", input_type="text", label="Log directory",
    description="A directory on a persistent datastore, as the host sees it: "
                "[datastore1] logs/host01/.", required=True,
    validation=r"\[[A-Za-z0-9_.-]{1,64}\] [A-Za-z0-9_./-]{1,200}", placeholder="[datastore1] logs/esxi01"))
TEMPLATES.param(ParamMeta(
    name="DUMP_SERVER", input_type="text", label="Dump collector address",
    description="The address of the collector that receives a host core dump.",
    required=True, validation=r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9A-Fa-f:]{2,45}",
    placeholder="10.20.0.30"))
TEMPLATES.param(ParamMeta(
    name="DUMP_PORT", input_type="number", label="Dump collector port",
    description="The UDP port the collector listens on.", required=True,
    min_value=1, max_value=65535, default="6500"))
TEMPLATES.param(ParamMeta(
    name="DUMP_VMK", input_type="identifier", label="vmk interface for dumps",
    description="The virtual interface the dump is sent from (vmk0, ...).", required=True,
    default="vmk0"))
TEMPLATES.param(ParamMeta(
    name="AUDIT_LOG_SIZE", input_type="number", label="Audit log size (MiB)",
    description="Size of the local audit record store, enough for a week of records.",
    required=True, min_value=64, max_value=40960, default="1024"))
TEMPLATES.param(ParamMeta(
    name="MGMT_NET", input_type="text", label="Management network",
    description="The network the firewall lets through, in CIDR form.",
    required=True, validation=r"[0-9A-Fa-f:.]{3,45}/[0-9]{1,3}", placeholder="10.20.0.0/24"))
TEMPLATES.param(ParamMeta(
    name="VMK", input_type="identifier", label="vmk interface",
    description="The virtual interface the hardware management controller uses (vmk1, ...).",
    required=True, placeholder="vmk1"))
TEMPLATES.param(ParamMeta(
    name="ISCSI_ADAPTER", input_type="identifier", label="iSCSI adapter",
    description="The adapter as the host names it (vmhba64, ...).", required=True, placeholder="vmhba64"))
TEMPLATES.param(ParamMeta(
    name="CHAP_NAME", input_type="text", label="CHAP user name",
    description="The user name the target expects for mutual CHAP.", required=True,
    validation=r"[A-Za-z0-9_.@-]{1,64}", placeholder="esxi01-chap"))
TEMPLATES.param(ParamMeta(
    name="CHAP_SECRET", input_type="password", label="CHAP secret",
    description="The secret the target expects. It is sent to the host and never stored.",
    required=True))


def _add(sec, description, statements, verify=None, warning=None, params=(), restart=False,
         reaudit=False):
    """A fix with its own PASS/FAIL check, or one judged by the module's audit rule.

    `reaudit` is for a control the audit scores: the rule that reported the finding is
    the rule that has to pass afterwards, so no separate read-back is written.
    """
    TEMPLATES.add(HardeningTemplate(
        check_id=f"ESXI-{sec}", description=description, statements=statements,
        verify_statements=list(verify or []), parameters=list(params), warning=warning,
        requires_restart=restart, verify_by_reaudit=reaudit))


def _read(path: str, field: str) -> str:
    return (f"esxcli system settings advanced list -o {path} | awk -F': ' '/^ *{field}:/ "
            "{ sub(/^ */, \"\", $2); print $2; exit }'")


def adv_int(sec, description, path, value, cond, warning=None, params=()):
    """cond: a test on $v (the read-back integer), e.g. '[ \"$v\" -le 600 ]'."""
    _add(sec, description, [f"esxcli system settings advanced set -o {path} -i {value}"],
         [f"v=$({_read(path, 'Int Value')}); if [ -n \"$v\" ] && {cond}; then echo PASS; else echo FAIL; fi"],
         warning=warning, params=params)


def adv_str(sec, description, path, value, cond, warning=None, params=()):
    _add(sec, description, [f"esxcli system settings advanced set -o {path} -s '{value}'"],
         [f"v=$({_read(path, 'String Value')}); if {cond}; then echo PASS; else echo FAIL; fi"],
         warning=warning, params=params)


# 1 Install
_add("2.4", "Set the VIB acceptance level to PartnerSupported",
     ["esxcli software acceptance set --level=PartnerSupported"],
     ["case \"$(esxcli software acceptance get)\" in VMwareCertified|VMwareAccepted|PartnerSupported) echo PASS;; "
      "*) echo FAIL;; esac"],
     warning="Community-supported VIBs can no longer be installed; esxcli refuses the change while any are installed.",
     params=["CONFIRM"])
_add("2.3", "Enforce Secure Boot", ["esxcli system settings encryption set --require-secure-boot=T"],
     ["esxcli system settings encryption get | grep -q 'Require Secure Boot: true' && echo PASS || echo FAIL"],
     warning="The host only boots with UEFI Secure Boot enabled in its firmware and a TPM 2.0; check both first. "
             "Takes effect at the next reboot.", params=["CONFIRM"], restart=True)
_add("2.8", "Protect the host configuration with the TPM", ["esxcli system settings encryption set --mode=TPM"],
     ["esxcli system settings encryption get | grep -q 'Mode: TPM' && echo PASS || echo FAIL"],
     warning="Needs a TPM 2.0. Back up the recovery key (esxcli system settings encryption recovery list) - "
             "without it a replaced TPM leaves the host unbootable.", params=["CONFIRM"], restart=True)
_add("2.5", "Allow only executables from installed VIBs",
     ["esxcli system settings encryption set --require-exec-installed-only=T"],
     ["esxcli system settings encryption get | grep -q 'Require Executables Only From Installed VIBs: true' "
      "&& echo PASS || echo FAIL"],
     warning="Scripts and binaries copied to the host outside a VIB stop running. Takes effect at the next reboot.",
     params=["CONFIRM"], restart=True)

# 2 Communication
_add("2.6", "Configure and enable NTP",
     ["set -- $(echo '{NTP_SERVERS}' | tr ',' ' '); a=''; for s in \"$@\"; do a=\"$a -s $s\"; done; "
      "esxcli system ntp set $a -e true; esxcli network firewall ruleset set -r ntpClient -e true"],
     ["esxcli system ntp get | grep -q 'Enabled: true' && esxcli system ntp get | grep -qE 'Server: .+' "
      "&& echo PASS || echo FAIL"], params=["NTP_SERVERS"])
_add("5.2", "Enable the firewall with a default DROP action",
     ["esxcli network firewall set --enabled=true --default-action=false"],
     ["esxcli network firewall get | grep -q 'Default Action: DROP' && esxcli network firewall get | "
      "grep -q 'Enabled: true' && echo PASS || echo FAIL"],
     warning="Traffic not allowed by a ruleset is dropped.", params=["CONFIRM"])
adv_int("3.3", "Disable the Managed Object Browser", "/Config/HostAgent/plugins/solo/enableMob", 0, "[ \"$v\" = 0 ]")
_add("3.6", "Disable SNMP", ["esxcli system snmp set --enable=false"],
     ["esxcli system snmp get | grep -q 'Enable: false' && echo PASS || echo FAIL"],
     warning="Monitoring systems that poll this host over SNMP stop receiving data.", params=["CONFIRM"])
_add("5.3", "Clear the dvfilter API bind address", ["esxcli system settings advanced set -o /Net/DVFilterBindIpAddress -d"],
     [f"v=$({_read('/Net/DVFilterBindIpAddress', 'String Value')}); [ -z \"$v\" ] && echo PASS || echo FAIL"],
     warning="Network security appliances that use the dvfilter API stop working.", params=["CONFIRM"])
_add("3.4", "Stop and disable the SLP service",
     ["/etc/init.d/slpd stop; esxcli network firewall ruleset set -r CIMSLP -e 0; chkconfig slpd off"],
     ["chkconfig --list | awk '$1==\"slpd\" {print $2}' | grep -qx off && /etc/init.d/slpd status 2>&1 | "
      "grep -qi 'not running' && echo PASS || echo FAIL"],
     warning="CIM-based hardware monitoring that discovers the host through SLP stops finding it.", params=["CONFIRM"])
adv_int("5.4", "Block guest BPDUs", "/Net/BlockGuestBPDU", 1, "[ \"$v\" = 1 ]")
_add("NTP", "Configure and enable NTP for the ESXi 6.7/7.0 control",
     ["set -- $(echo '{NTP_SERVERS}' | tr ',' ' '); a=''; for s in \"$@\"; do a=\"$a -s $s\"; done; "
      "esxcli system ntp set $a -e true; /etc/init.d/ntpd start; esxcli network firewall ruleset set -r ntpClient -e true"],
     ["esxcli system ntp get | grep -q 'Enabled: true' && esxcli system ntp get | grep -qE 'Server: .+' "
      "&& /etc/init.d/ntpd status 2>&1 | grep -qi 'is running' && echo PASS || echo FAIL"], params=["NTP_SERVERS"])
_add("DCUI-DISABLED", "Set the DCUI startup policy to manual and stop it",
     ["chkconfig DCUI off; /etc/init.d/DCUI stop 2>/dev/null || true"],
     ["chkconfig --list | awk '$1==\"DCUI\" {print $2}' | grep -qx off && echo PASS || echo FAIL"],
     warning="The direct console UI at the physical console is no longer available; the host can then only be "
             "reached over the network or through vCenter.", params=["CONFIRM"])

_add("6.5.2", "Use FIPS 140-2 cryptography for SSH", ["esxcli system security fips140 ssh set -e true"],
     ["esxcli system security fips140 ssh get | grep -q 'Enabled: true' && echo PASS || echo FAIL"],
     warning="SSH clients that only offer non-FIPS algorithms can no longer connect.")

# 3 Logging
_add("4.2", "Send logs to a remote syslog collector",
     ["esxcli system syslog config set --loghost='{SYSLOG_HOST}'; esxcli network firewall ruleset set -r syslog -e true; "
      "esxcli system syslog reload"],
     [f"v=$({_read('/Syslog/global/logHost', 'String Value')}); [ \"$v\" = '{{SYSLOG_HOST}}' ] && echo PASS || echo FAIL"],
     params=["SYSLOG_HOST"])
_add("4.6", "Store audit records on the host", ["esxcli system auditrecords local enable"],
     [f"v=$({_read('/Syslog/global/auditRecord/storageEnable', 'Int Value')}); [ \"$v\" = 1 ] && echo PASS || echo FAIL"])
_add("4.9", "Send audit records to the remote collector", ["esxcli system auditrecords remote enable"],
     [f"v=$({_read('/Syslog/global/auditRecord/remoteEnable', 'Int Value')}); [ \"$v\" = 1 ] && echo PASS || echo FAIL"])
adv_int("4.5", "Disable log filtering", "/Syslog/global/logFilteringEnabled", 0, "[ \"$v\" = 0 ]")
adv_str("4.4", "Set the host agent log level to info", "/Config/HostAgent/log/level", "info", "[ \"$v\" = info ]")
adv_int("4.10", "Check the syslog collector's certificate", "/Syslog/global/certificate/checkSSLCerts", 1, "[ \"$v\" = 1 ]")

# 4 Access
adv_str("3.11", "Require complex passwords (15 characters minimum)", "/Security/PasswordQualityControl",
        f"retry=3 {R.PASSWORD_POLICY}", f"echo \"$v\" | grep -q '{R.PASSWORD_POLICY}'",
        warning="New and changed passwords must be at least 15 characters; existing passwords keep working.")
adv_int("3.12", "Lock accounts after 5 failed logins", "/Security/AccountLockFailures", 5, "[ \"$v\" -ge 1 ] && [ \"$v\" -le 5 ]")
adv_int("3.13", "Unlock accounts after 15 minutes", "/Security/AccountUnlockTime", 900, "[ \"$v\" -ge 900 ]")
adv_int("3.14", "Remember the last 5 passwords", "/Security/PasswordHistory", 5, "[ \"$v\" -ge 5 ]")
adv_int("3.15", "Expire passwords after 90 days", "/Security/PasswordMaxDays", 90, "[ \"$v\" -ge 1 ] && [ \"$v\" -le 90 ]",
        warning="Local account passwords older than 90 days must be changed at the next login, root included.",
        params=["CONFIRM"])
adv_str("3.18", "Allow only root to override lockdown mode at the DCUI", "/DCUI/Access", "root", "[ \"$v\" = root ]",
        warning="Other accounts listed in DCUI.Access lose DCUI access in lockdown mode.", params=["CONFIRM"])

# 5 Console
adv_int("3.7", "Time out the DCUI after 600 seconds", "/UserVars/DcuiTimeOut", 600, "[ \"$v\" -ge 1 ] && [ \"$v\" -le 600 ]")
_add("3.2", "Disable and stop the ESXi shell", ["vim-cmd hostsvc/disable_esx_shell; vim-cmd hostsvc/stop_esx_shell"],
     ["chkconfig --list | awk '$1==\"ESXShell\" {print $2}' | grep -qx off && /etc/init.d/ESXShell status 2>&1 | "
      "grep -qi 'not running' && echo PASS || echo FAIL"])
adv_int("3.8", "Close idle shell and SSH sessions after 300 seconds", "/UserVars/ESXiShellInteractiveTimeOut", 300,
        "[ \"$v\" -ge 1 ] && [ \"$v\" -le 300 ]")
adv_int("3.9", "Stop the shell services 1 hour after they start", "/UserVars/ESXiShellTimeOut", 3600,
        "[ \"$v\" -ge 1 ] && [ \"$v\" -le 3600 ]",
        warning="SSH and the ESXi shell turn themselves off one hour after being started.", params=["CONFIRM"])
adv_int("3.17", "Close idle Host Client sessions after 900 seconds", "/UserVars/HostClientSessionTimeout", 900,
        "[ \"$v\" -ge 1 ] && [ \"$v\" -le 900 ]")
adv_str("3.24", "Set the DCUI welcome message", "/Annotations/WelcomeMessage", "{BANNER_TEXT}", "[ -n \"$v\" ]",
        params=["BANNER_TEXT"])
adv_str("3.25", "Set the SSH login banner", "/Config/Etc/issue", "{BANNER_TEXT}", "[ -n \"$v\" ]",
        params=["BANNER_TEXT"])
adv_int("3.10", "Show the ESXi shell warning", "/UserVars/SuppressShellWarning", 0, "[ \"$v\" = 0 ]")
adv_int("2.9", "Show the hyperthreading warning", "/UserVars/SuppressHyperthreadWarning", 0, "[ \"$v\" = 0 ]")

# 7 Network
_POLICY_SET = ("--allow-forged-transmits=false", "--allow-mac-change=false", "--allow-promiscuous=false")
_POLICY_FIELD = ("Allow Forged Transmits", "Allow MAC Address Changes", "Allow Promiscuous")
_PG_LIST = ("esxcli network vswitch standard portgroup list | tail -n +3 | "
            "awk '{ $NF=\"\"; $(NF-1)=\"\"; $(NF-2)=\"\"; sub(/ +$/, \"\"); print }'")
_POLICY_TEXT = ("forged transmits", "MAC address changes", "promiscuous mode")
for _sec, _opt, _field, _text, _warn in zip(
        ("5.6", "5.7", "5.8"), _POLICY_SET, _POLICY_FIELD, _POLICY_TEXT,
        ("VMs that send frames with a different source MAC (nested ESXi, some load balancers) lose connectivity.",
         "VMs that change their MAC address inside the guest (some clusters, nested ESXi) lose connectivity.",
         "Network monitors and IDS VMs that rely on promiscuous mode stop seeing other VMs' traffic.")):
    _add(_sec, f"Reject {_text} on every standard vSwitch and port group",
         ["esxcli network vswitch standard list | grep -E '^[^ ]' | while read -r v; do "
          f"esxcli network vswitch standard policy security set -v \"$v\" {_opt} || exit 1; done && "
          f"{_PG_LIST} | while read -r p; do esxcli network vswitch standard portgroup policy security set -p \"$p\" "
          f"{_opt} || exit 1; done"],
         ["r=PASS; esxcli network vswitch standard list | grep -E '^[^ ]' | while read -r v; do "
          f"esxcli network vswitch standard policy security get -v \"$v\" | grep -q '{_field}: true' && echo FAIL; done; "
          f"{_PG_LIST} | while read -r p; do esxcli network vswitch standard portgroup policy security get -p \"$p\" | "
          f"grep -q '{_field}: true' && echo FAIL; done; echo $r"],
         warning=_warn, params=["CONFIRM"])
adv_int("2.10", "Salt transparent page sharing per VM", "/Mem/ShareForceSalting", 2, "[ \"$v\" = 2 ]")

# ── What the operator decides ────────────────────────────────────────────
# The document marks these Manual because it cannot know which datastore, which
# network, which vmk or which iSCSI adapter the site uses. The operator names it in
# the run form; the host makes the change and the fix reads it back.

_add("2.7", "Enable NTP and start the daemon",
     ["set -- $(echo '{NTP_SERVERS}' | tr ',' ' '); a=''; for s in \"$@\"; do a=\"$a -s $s\"; done; "
      "esxcli system ntp set $a -e true; /etc/init.d/ntpd start"],
     ["esxcli system ntp get | grep -q 'Enabled: true' && /etc/init.d/ntpd status 2>&1 | grep -qi 'is running' "
      "&& echo PASS || echo FAIL"], params=["NTP_SERVERS"])
_add("3.5", "Stop and disable the CIM broker",
     ["/etc/init.d/sfcbd-watchdog stop 2>/dev/null || true; chkconfig sfcbd-watchdog off"],
     ["chkconfig --list | awk '$1==\"sfcbd-watchdog\" {print $2}' | grep -qx off && echo PASS || echo FAIL"],
     warning="CIM-based monitoring and hardware health plugins stop working on this host.", params=["CONFIRM"])
_add("4.1", "Store the system logs on a persistent datastore",
     ["esxcli system syslog config set --logdir='{LOG_DIR}'; esxcli system syslog reload"],
     ["esxcli system syslog config get | grep -qF 'Local Log Output: {LOG_DIR}' && "
      "esxcli system syslog config get | grep -q 'Local Log Output Is Persistent: true' && echo PASS || echo FAIL"],
     params=["LOG_DIR"], warning="Logs written so far stay on the scratch partition.")
_add("4.7", "Store the audit records on a persistent datastore",
     ["esxcli system auditrecords local set --logdir='{LOG_DIR}'"],
     ["esxcli system auditrecords local get | grep -qF '{LOG_DIR}' && echo PASS || echo FAIL"],
     params=["LOG_DIR"])
_add("4.8", "Size the audit record store for a week",
     ["esxcli system auditrecords local set --logsize={AUDIT_LOG_SIZE}"],
     ["esxcli system auditrecords local get | grep -q '{AUDIT_LOG_SIZE}' && echo PASS || echo FAIL"],
     params=["AUDIT_LOG_SIZE"])
_add("5.1", "Limit every enabled firewall ruleset to the management network",
     ["esxcli network firewall ruleset list | awk '$2==\"true\" {print $1}' | while read -r r; do "
      "esxcli network firewall ruleset set -r \"$r\" -a false; "
      "esxcli network firewall ruleset allowedip add -r \"$r\" -i '{MGMT_NET}'; done"],
     ["bad=$(esxcli network firewall ruleset list | awk '$2==\"true\" {print $1}' | while read -r r; do "
      "esxcli network firewall ruleset allowedip list -r \"$r\" | grep -q '{MGMT_NET}' || echo x; done | wc -l); "
      "[ \"$bad\" = 0 ] && echo PASS || echo FAIL"],
     params=["MGMT_NET", "CONFIRM"],
     warning="A ruleset that does not carry this network stops serving the clients that use it; "
             "check the management address is inside it first.")
_add("5.5", "Remove the vmk interface the hardware management controller uses",
     # Removal is one-way, so the fix only removes an interface that is still there:
     # a second run finds it gone and finishes instead of failing on a name esxcli no
     # longer knows.
     ["if esxcli network ip interface list | grep -q 'Name: {VMK}'; then "
      "esxcli network ip interface remove -i '{VMK}'; fi"],
     ["esxcli network ip interface list | grep -q 'Name: {VMK}' && echo FAIL || echo PASS"],
     params=["VMK", "CONFIRM"],
     warning="Anything that reaches the host over this interface loses it, including a management "
             "controller that is bridged through it.")
_add("6.3.1", "Require mutual CHAP on the iSCSI adapter",
     ["esxcli iscsi adapter auth chap set -A '{ISCSI_ADAPTER}' -d mutual -l required "
      "-N '{CHAP_NAME}' -S '{CHAP_SECRET}'"],
     params=["ISCSI_ADAPTER", "CHAP_NAME", "CHAP_SECRET"], reaudit=True,
     warning="A target that does not accept the CHAP credentials stops being reachable from this host.")

# SSH daemon settings: one directive each, written to /etc/ssh/sshd_config and read back.
_SSHD = (
    ("6.5.1", "FipsModeCiphers", "yes"),
    ("6.5.3", "GatewayPorts", "no"),
    ("6.5.4", "HostbasedAuthentication", "no"),
    ("6.5.5", "ClientAliveCountMax", "3"),
    ("6.5.6", "ClientAliveInterval", "200"),
    ("6.5.7", "Banner", "/etc/issue"),
    ("6.5.8", "IgnoreRhosts", "yes"),
    ("6.5.9", "AllowStreamLocalForwarding", "no"),
    ("6.5.10", "AllowTcpForwarding", "no"),
    ("6.5.11", "PermitTunnel", "no"),
    ("6.5.12", "PermitUserEnvironment", "no"),
)
for _sec, _key, _value in _SSHD:
    _add(_sec, f"Set {_key} {_value} in the SSH daemon configuration",
         ["f=/etc/ssh/sshd_config; [ -f \"$f\" ] || { echo \"$f not found\"; exit 1; }\n"
          "[ -f \"$f.ngc.bak\" ] || cp -p \"$f\" \"$f.ngc.bak\"\n"
          f"if grep -qiE '^[[:space:]]*{_key}([[:space:]]|$)' \"$f\"; then\n"
          f"  sed -i -E 's|^[[:space:]]*{_key}.*|{_key} {_value}|I' \"$f\"\n"
          "else\n"
          f"  printf '\\n{_key} {_value}\\n' >> \"$f\"\n"
          "fi\n"
          # The host's own sshd is the judge: a directive it does not know would stop
          # the daemon at the next restart, so the file goes back if it is refused.
          "if command -v sshd >/dev/null 2>&1 && ! sshd -t -f \"$f\" >/dev/null 2>&1; then\n"
          "  cp -p \"$f.ngc.bak\" \"$f\"; echo \"sshd refused the configuration; it was put back\"; exit 1\n"
          "fi"],
         [f"grep -qiE '^[[:space:]]*{_key}[[:space:]]+{_value.replace('/', chr(92) + '/')}([[:space:]]|$)' "
          f"/etc/ssh/sshd_config && echo PASS || echo FAIL"],
         warning="The SSH daemon reads this at its next restart.")

# ── Virtual machine settings: the .vmx on the datastore ──────────────────

_VMX_WARNING = ("The value is written to every VM's .vmx file. A powered-on VM rewrites its file when it "
                "powers off, so power the VMs off first; the fix names the VMs it could not reach.")


def _vmx_fix(sec: str, description: str, key: str, value: str, warning: str = _VMX_WARNING) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=f"ESXI-{sec}", description=description,
        statements=[vmx.set_key(key, value)], verify_statements=[vmx.check_key(key, value)],
        warning=warning))


# The flags: TRUE is the value the control asks for, FALSE is the one it forbids.
for _sec, _key, _value in (
        ("7.4", "mks.enable3d", "FALSE"),
        ("7.6", "RemoteDisplay.maxConnections", "1"),
        ("7.8", "isolation.device.edit.disable", "TRUE"),
        ("7.9", "isolation.device.connectable.disable", "TRUE"),
        ("7.17", "isolation.tools.dnd.disable", "TRUE"),
        ("7.18", "isolation.tools.copy.disable", "TRUE"),
        ("7.19", "isolation.tools.paste.disable", "TRUE"),
        ("7.21", "isolation.tools.diskShrink.disable", "TRUE"),
        ("7.22", "isolation.tools.diskWiper.disable", "TRUE"),
        ("7.24", "tools.guestlib.enableHostInfo", "FALSE"),
        ("7.26", "log.keepOld", "10"),
        ("7.27", "log.rotateSize", "2048000"),
        ("7.28", "tools.setInfo.sizeLimit", "1048576"),
        ("VM-AUTOLOGON", "isolation.tools.ghi.autologon.disable", "TRUE"),
        ("VM-BIOS-BBS", "isolation.bios.bbs.disable", "TRUE"),
        ("VM-GHI-PROTOCOL", "isolation.tools.ghi.protocolhandler.info.disable", "TRUE"),
        ("VM-UNITY-TASKBAR", "isolation.tools.unity.taskbar.disable", "TRUE"),
        ("VM-UNITY-ACTIVE", "isolation.tools.unityActive.disable", "TRUE"),
        ("VM-UNITY-WINDOW", "isolation.tools.unity.windowContents.disable", "TRUE"),
        ("VM-UNITY-PUSH", "isolation.tools.unity.push.update.disable", "TRUE"),
        ("VM-DND-GET", "isolation.tools.vmxDnDVersionGet.disable", "TRUE"),
        ("VM-DND-SET", "isolation.tools.guestDnDVersionSet.disable", "TRUE"),
        ("VM-SHELL-ACTION", "isolation.ghi.host.shellAction.disable", "TRUE"),
        ("VM-DISK-TOPO", "isolation.tools.dispTopoRequest.disable", "TRUE"),
        ("VM-TRASH-FOLDER", "isolation.tools.trashFolderState.disable", "TRUE"),
        ("VM-GHI-TRAYICON", "isolation.tools.ghi.trayicon.disable", "TRUE"),
        ("VM-UNITY", "isolation.tools.unity.disable", "TRUE"),
        ("VM-UNITY-INTERLOCK", "isolation.tools.unityInterlockOperation.disable", "TRUE"),
        ("VM-GETCREDS", "isolation.tools.getCreds.disable", "TRUE"),
        ("VM-HGFS", "isolation.tools.hgfsServerSet.disable", "TRUE"),
        ("VM-GHI-LAUNCHMENU", "isolation.tools.ghi.launchmenu.change", "FALSE"),
        ("VM-MEMSCHED-FAKE", "isolation.tools.memSchedFakeSampleStats.disable", "TRUE"),
        ("VM-GUI-OPTIONS", "isolation.tools.setGUIOptions.enable", "FALSE"),
        ("VM-VIX", "isolation.tools.vixMessage.disable", "TRUE"),
        ("VM-VNC", "RemoteDisplay.vnc.enabled", "FALSE")):
    _vmx_fix(_sec, f"Set {_key} = {_value} on every virtual machine", _key, _value)

# 7.23: page sharing is what the hypervisor does by default, so the fix has to
# write the value rather than remove a key, and the cost is real memory.
_vmx_fix("7.23", "Set sched.mem.pshare.enable = FALSE on every virtual machine",
         "sched.mem.pshare.enable", "FALSE",
         warning="The host stops detecting identical memory pages, so the same workload needs more "
                 "physical memory - often noticeably more on a host that runs many cloned guests. "
                 + _VMX_WARNING)

# Devices a VM does not need are switched off rather than removed: the device
# number differs per VM, and a key that is absent falls back to the VM's default.
for _sec, _devices in (
        ("7.7", "pciPassthru"),
        ("7.10", "sound"),
        ("7.12", "usb"),
        ("7.13", "serial"),
        ("7.14", "parallel"),
        ("7.15", "ide"),
        ("7.16", "floppy")):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"ESXI-{_sec}",
        description=f"Switch off every {_devices} device the virtual machine does not need",
        statements=[vmx.set_present_false(_devices)],
        verify_statements=[vmx.check_present_false(_devices)],
        warning="A VM that still uses the device loses it; check its configuration first, then power it "
                "off and on."))


_add("COREDUMP-NETWORK", "Send host core dumps to a collector",
     ["esxcli system coredump network set --interface-name {DUMP_VMK} --server-ip {DUMP_SERVER} "
      "--server-port {DUMP_PORT}",
      "esxcli system coredump network set --enable=true"],
     ["esxcli system coredump network get | grep -q 'Network Coredump Enabled: true' && "
      "esxcli system coredump network get | grep -q 'Network Dump Server IP: {DUMP_SERVER}' "
      "&& echo PASS || echo FAIL"],
     warning="The host sends its core dump to this collector over the network; check it is reachable "
             "from the dump interface before a crash needs it.",
     params=["DUMP_VMK", "DUMP_SERVER", "DUMP_PORT"])

# ── Controls whose value only the operator knows ─────────────────────────

TEMPLATES.param(ParamMeta(
    name="PORTGROUP", input_type="text", label="Port group",
    description="The standard-switch port group the audit names, exactly as esxcli lists it.",
    required=True, validation=r"[A-Za-z0-9 ._-]{1,64}", placeholder="VM Network"))
TEMPLATES.param(ParamMeta(
    name="VLAN_ID", input_type="number", label="VLAN ID",
    description="The VLAN that port group belongs on (1-4094). It must not be the native VLAN and "
                "must not be 4095, which means the guest tags its own traffic.",
    required=True, min_value=2, max_value=4094, placeholder="110"))
TEMPLATES.param(ParamMeta(
    name="ADMIN_USER", input_type="text", label="Administrator account name",
    description="A named account for day-to-day administration, leaving root for emergencies.",
    required=True, validation=r"[A-Za-z][A-Za-z0-9._-]{2,31}", placeholder="esxadmin"))
TEMPLATES.param(ParamMeta(
    name="ADMIN_PASSWORD", input_type="password", label="Administrator password",
    description="The password of that account. It has to meet the host's length policy and is never "
                "shown again.", required=True))


def _vlan(sec: str, description: str, vlan_hint: str) -> None:
    _add(sec, description,
         ["esxcli network vswitch standard portgroup set -p '{PORTGROUP}' -v {VLAN_ID}"],
         [], warning="Every virtual machine on that port group moves to the new VLAN at once: its "
                     "address and gateway have to exist there, or it loses the network. "
                     + vlan_hint,
         params=["PORTGROUP", "VLAN_ID"], reaudit=True)


_vlan("5.9", "Move the port group the operator names off the native VLAN",
      "A guest that expects untagged traffic on the native VLAN stops working until it is moved.")
_vlan("5.10", "Give the port group the operator names its own VLAN instead of VGT",
      "The guests on it have to stop tagging their own VLANs; each one gets the VLAN set here.")

_add("NON-ROOT-ADMIN", "Create the named administrator account the operator supplies",
     ["esxcli system account add -i '{ADMIN_USER}' -p '{ADMIN_PASSWORD}' -c '{ADMIN_PASSWORD}' "
      "-d 'CIS administrator' && esxcli system permission set -i '{ADMIN_USER}' -r Admin"],
     [], warning="The account is created with the Administrator role at the root of the inventory and "
                 "receives the password given. The host's password policy still applies at the next "
                 "change.",
     params=["ADMIN_USER", "ADMIN_PASSWORD"], reaudit=True)

TEMPLATES.add(HardeningTemplate(
    check_id="ESXI-VM-NONPERSISTENT",
    description="Turn every nonpersistent disk into a persistent one",
    statements=[vmx.set_disks_persistent()], verify_statements=[vmx.check_disks_persistent()],
    warning="A nonpersistent disk throws away everything the guest writes when it powers off; a VM "
            "that relies on that today starts keeping its changes. Power the VMs off first: a running "
            "VM rewrites its .vmx when it powers off, and the fix names those it could not reach."))

# Guidance only
_GUIDANCE = {
    "2.2": "Patch the host with vSphere Lifecycle Manager or esxcli software profile update.",
    "2.5": "Remove unapproved community VIBs: esxcli software vib remove -n <vib>.",
    "5.1": "Limit each enabled ruleset to management networks: esxcli network firewall ruleset set -r <ruleset> -a false; "
           "esxcli network firewall ruleset allowedip add -r <ruleset> -i <network>.",
    "4.1": "Set Syslog.global.logDir to a directory on a persistent datastore.",
    "3.1": "When auditing and hardening are done: vim-cmd hostsvc/disable_ssh; vim-cmd hostsvc/stop_ssh. "
           "(This module connects over SSH, so it does not turn SSH off itself.)",
    "3.20": "Enable lockdown mode from vCenter (Configure > System > Security Profile > Lockdown Mode).",
    "6.3.1": "Configure mutual CHAP on each iSCSI adapter and target.",
    # Controls only the ESXi 6.7 and 7.0 documents carry.
    "VLAN-VGT-0": "Move port groups off VLAN 4095 and 0 unless the guests tag VLANs themselves.",
    "SSH-AUTHORIZED-KEYS": "Empty /etc/ssh/keys-root/authorized_keys (ESXi keeps root's keys outside the home "
                           "directory, so a fetched copy that looks empty is not proof - read the file on the host).",
    "NON-ROOT-ADMIN": "Create a named Administrator account on the host (Host Client > Manage > Security & Users); "
                      "root is then only for emergencies.",
    "VDS-PORT-OVERRIDE": "Disable 'Override port policies' on every port group of the distributed switches "
                         "(vCenter holds these settings; the host's SSH connection cannot read them).",
}
for _r in R.all_rules():
    _key = _r.id[len("ESXI-"):]
    _t = TEMPLATES.templates.get(_r.id)
    if _t is not None and not _t.manual_only:
        # A fix that proves itself stays a fix even when the document calls the control
        # Manual. The audit still reports the control for review - the run never turns it
        # into a pass - but the operator can make the change here instead of on the host.
        continue
    TEMPLATES.manual(_r.id, _GUIDANCE.get(_key)
                     or (_t.description if _t is not None else _r.remediation))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "ESXI-3.1":
        "SSH is this module's own transport: turning it off in the same session ends the run and leaves no way back in",
    "ESXI-3.20":
        "lockdown mode is entered over the vSphere API, and from the host it ends the SSH session it is entered from",
    "ESXI-3.21":
        "strict lockdown also stops the DCUI, so entering it from the host removes the console as well as the SSH session",
    "ESXI-VDS-PORT-OVERRIDE":
        "port-level overrides belong to the distributed switch, which is vCenter's object and not the host's",
}
