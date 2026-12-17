"""A restricted Junos fix catalog; topology and credentials stay operator-owned."""

from app.modules.benchmark.templates import HardeningTemplate, TemplateSet

from .rules import all_rules

TEMPLATES = TemplateSet()

# Only fixed CLI leaves/subtrees with configuration-based verification. Avoid
# creating management listeners, changing access paths or inventing credentials.
FIXES = {
    "6.10.3.4": "delete system services xnm-ssl sslv3-support",
    "6.10.5.7": "delete system services rest api-explorer",
    "6.10.7": "delete system services reverse-telnet",
    "6.10.9": "delete system services finger",
    "6.15": "set system internet-options no-multicast-echo",
    "6.16": "set system internet-options no-ping-record-route",
    "6.17": "set system internet-options no-ping-time-stamp",
    "6.18": "set system time-zone UTC",
    "6.21": "set system no-redirects",
    "6.22": "set system no-redirects-ipv6",
}

NOT_A_SETTING = {}
for rule in all_rules():
    if rule.section in FIXES:
        TEMPLATES.add(HardeningTemplate(
            check_id=rule.id, description=rule.title, statements=[FIXES[rule.section]],
            warning="Review the effect on clients and operational procedures before applying.",
            verify_by_reaudit=True,
        ))
    else:
        TEMPLATES.manual(rule.id, rule.remediation)
        if not rule.manual:
            NOT_A_SETTING[rule.id] = (
                "Requires operator validation of platform support, service dependencies, topology or credentials."
            )
