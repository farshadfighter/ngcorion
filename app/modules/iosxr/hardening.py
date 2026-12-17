"""IOS XR hardening templates. Topology-dependent changes require review."""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from .rules import all_rules

TEMPLATES = TemplateSet()

for param in (
    ParamMeta(name="HOSTNAME", input_type="text", label="Hostname", description="Configured router hostname.", placeholder="core-rtr-01",
              validation=r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}"),
    ParamMeta(name="SYSLOG_SOURCE", input_type="text", label="Logging source interface", description="Interface used to source syslog packets.",
              placeholder="GigabitEthernet0/0/0/0", validation=r"[A-Za-z][A-Za-z0-9/._-]{0,63}"),
    ParamMeta(name="BANNER", input_type="text", label="Login banner", description="Notice shown before or after login.",
              default="Authorized access only. All activity is logged.",
              validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"),
):
    TEMPLATES.param(param)

# Each block stages configuration only. The XR connector commits separately
# after every line has been accepted, then the service re-runs the audit rule.
_BLOCKS = {
    "1.2.1": ("hostname {HOSTNAME}", ["HOSTNAME"]),
    "1.2.3": ("ssh timeout 60", []),
    "1.4.2": ("logging buffered 64000", []),
    "1.4.5": ("logging trap informational", []),
    "1.4.6": ("service timestamps log datetime msec", []),
    "1.4.7": ("logging source-interface {SYSLOG_SOURCE}", ["SYSLOG_SOURCE"]),
    "1.5.1": ("no snmp-server community private", []),
    "1.5.2": ("no snmp-server community public", []),
    "1.5.6": ("snmp-server traps snmp authentication", []),
    "1.6.3": ("line console\n exec-timeout 10 0", []),
    "1.7.1": ("banner login ^{BANNER}^", ["BANNER"]),
    "1.7.2": ("banner exec ^{BANNER}^", ["BANNER"]),
}

NOT_A_SETTING = {}
for rule in all_rules():
    block = _BLOCKS.get(rule.section)
    if block is None:
        TEMPLATES.manual(rule.id, rule.remediation)
        if not rule.manual:
            NOT_A_SETTING[rule.id] = (
                "the release is upgraded, not configured" if rule.section == "0.1" else
                "requires a device-specific change reviewed against the operational design")
    else:
        statement, parameters = block
        TEMPLATES.add(HardeningTemplate(
            check_id=rule.id, description=rule.title, statements=[statement],
            parameters=parameters, verify_by_reaudit=True))
