"""Report the hardening coverage of every benchmark family, from the code.

Each rule the audit can score lands in exactly one bucket:

  auto       a fix exists and needs nothing from the operator
  params     a fix exists and needs a value only the operator knows
  explained  the audit scores it, there is no fix, and the module's
             NOT_A_SETTING says why it cannot have one
  unfixed    the audit scores it, but no fix exists - a defect
  review     the document itself reports it for review, and no fix exists

`unfixed` is the real backlog. `review` is only a backlog for the items the
document does not actually put out of reach: this tool clusters both by the
mechanism their remediation text describes, so the work can be planned by
mechanism (one helper fixes many controls) instead of one control at a time.

Usage:
    python3 -I scripts/benchmark_coverage.py                # summary + mechanisms
    python3 -I scripts/benchmark_coverage.py --family esxi   # one family, itemised
    python3 -I scripts/benchmark_coverage.py --markdown out.md
    python3 -I scripts/benchmark_coverage.py --json
"""
import argparse
import importlib
import json
import re
import sys
from collections import Counter, OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchmark_engine_stub as engine  # noqa: E402

LABEL = {
    "active_directory": "Active Directory", "esxi": "VMware ESXi", "mysql": "MySQL",
    "kubernetes": "Kubernetes", "panos": "Palo Alto PAN-OS", "sharepoint": "SharePoint",
    "mariadb": "MariaDB", "pfsense": "pfSense", "junos": "Juniper Junos",
    "redis": "Redis", "iis": "IIS", "vcenter": "vCenter", "dhcp_server": "DHCP Server",
    "dns_server": "DNS Server", "gaia": "Check Point Gaia", "postgresql": "PostgreSQL",
    "iosxr": "Cisco IOS XR", "oracle": "Oracle", "sophos": "Sophos Firewall",
    "mikrotik": "MikroTik", "bigip": "F5 BIG-IP", "huawei": "Huawei VRP",
    "h3c": "H3C", "nxos": "Cisco NX-OS", "docker": "Docker", "exchange": "Exchange",
    "nginx": "Nginx",
}

# The mechanism a remediation describes. Order matters: the first match wins, so
# the more specific shape is tested before the general one. This is how the work
# is batched: one mechanism, one helper, many controls.
MECHANISMS = [
    ("sql.revoke", r"\bREVOKE\b"),
    ("sql.user", r"\b(ALTER|DROP)\s+USER\b|\bACCOUNT\s+(LOCK|UNLOCK)\b"),
    ("sql.grant", r"\bGRANT\b|\bCREATE\s+(USER|ROLE)\b"),
    ("sql.change-master", r"\bCHANGE\s+(MASTER|REPLICATION)\b"),
    ("sql.set-global", r"\bSET\s+(GLOBAL|PERSIST)\b"),
    ("sql.drop-object", r"\bDROP\s+(DATABASE|TABLE|SCHEMA)\b"),
    ("k8s.manifest", r"\bkubectl\b|\bapiVersion:|--(kubelet|kube-proxy|encryption-provider|audit)"),
    # A user-right assignment and a security option are the same object: a setting of
    # the domain (or local) security policy. They are applied through a GPO, never by
    # the per-machine command a firewall or a switch would take.
    ("gpo.rights", r"User Rights|Security Settings|Local Policies|Account Policies|"
                   r"Advanced Audit Policy|Security Options"),
    ("gpo", r"\bGPO\b|\bGroup Policy\b|Set-GPRegistryValue|secedit|\bLGPO\b|netdom trust"),
    ("registry", r"\breg(add|\.exe)?\b|\bHKLM\\|\bHKEY_"),
    ("esxcli", r"\besxcli\b|\bvmware-cmd\b|\.vmx\b"),
    ("device-set", r"^(set|configure|edit|create|delete|unset|update)\s+\S", ),
    ("shell.file", r"^\s*(sudo\s+)?(chmod|chown|chgrp|rm|mv|cp|install|tee|cat|sed|echo)\b"),
    ("service", r"\b(systemctl|service|sysv-rc-conf)\b|restart the (service|daemon)"),
    ("sysctl", r"\bsysctl\b|\b/etc/sysctl"),
    ("config-key", r"^(Set|Add|Remove|Change|Enable|Disable|Clear|Reduce|Increase)\s+\S+\s*(to|from|=)"),
    ("upgrade", r"\b(upgrade|update to|patch|apply the latest|current release)\b"),
    # A menu path: the setting exists, but the document only describes where the
    # screen is. Whether the product can reach it is a separate question from
    # whether the fix is writable.
    ("console-only", r"^(In |Under |On )?(System|Device|Firewall|VPN|Services|Network|"
                     r"Security|Advanced|Administration|Central Administration|Site Settings|"
                     r"Application Management|Configuration|Monitoring|Settings|Policies|"
                     r"Authentication|Logging|Objects|Rules|Profiles|Interfaces)\s*>"),
    ("policy", r"\b(policy|procedure|document|plan|review|audit|train|separat|sign-off|"
               r"documented|approved|schedule)\b"),
    ("hardware", r"\b(UEFI|Secure Boot|TPM|BMC|iDRAC|iLO|BIOS|firmware|physical|console)\b"),
]


def mechanism(rule):
    """The mechanism the remediation describes, or 'other'."""
    text = (rule.remediation or "").strip()
    if not text:
        return "no-remediation"
    for name, pattern in MECHANISMS:
        if re.search(pattern, text, re.I):
            return name
    return "other"


def reasons_dict(spec):
    """The module's own NOT_A_SETTING table: id -> why it is not a setting."""
    package = spec.collect.__module__.rsplit(".", 1)[0]
    module = sys.modules.get(package + ".hardening")
    if module is None:
        module = importlib.import_module(package + ".hardening")
    return dict(getattr(module, "NOT_A_SETTING", None) or {})


def reasons(spec):
    """The ids the module says are not a setting, from its own NOT_A_SETTING."""
    return set(reasons_dict(spec))


def classify(specs):
    """Every rule of every family, in its bucket."""
    out = []
    for spec in specs:
        templates = spec.templates
        explained = reasons_dict(spec)
        for rule in spec.all_rules():
            template = templates.get(rule.id)
            has_fix = template is not None and not template.manual_only
            if has_fix:
                bucket = "auto" if templates.auto_fixable(rule.id) else "params"
            elif rule.manual:
                bucket = "review"
            elif rule.id in explained:
                bucket = "explained"
            else:
                bucket = "unfixed"
            out.append({
                "family": spec.key, "id": rule.id, "title": rule.title,
                "severity": getattr(rule.severity, "value", rule.severity),
                "bucket": bucket, "mechanism": mechanism(rule),
                "has_template": template is not None,
                "reason": explained.get(rule.id),
            })
    return out


def summarize(rows):
    per_family = OrderedDict()
    for row in rows:
        counts = per_family.setdefault(row["family"], Counter())
        counts[row["bucket"]] += 1
        counts["total"] += 1
    return per_family


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--family", help="itemise one family")
    parser.add_argument("--bucket", default="unfixed",
                        choices=["unfixed", "review", "params", "auto"],
                        help="which bucket to itemise (default: unfixed)")
    parser.add_argument("--markdown", help="also write the itemised backlog here")
    parser.add_argument("--write-baseline", metavar="PATH",
                        help="record the unfixed rule ids as the test suite's starting backlog")
    parser.add_argument("--json", action="store_true", help="print the rows as JSON")
    args = parser.parse_args()

    specs = engine.specs()
    rows = classify(specs)

    if args.write_baseline:
        ids = sorted({r["id"] for r in rows if r["bucket"] == "unfixed"})
        Path(args.write_baseline).write_text(json.dumps(ids, indent=0) + "\n", encoding="utf-8")
        print(f"written {args.write_baseline} ({len(ids)} rules)")
        return 0

    if args.json:
        print(json.dumps(rows, indent=1))
        return 0

    per_family = summarize(rows)
    totals = Counter()
    for counts in per_family.values():
        totals.update(counts)

    if args.family:
        for row in rows:
            if row["family"] == args.family and row["bucket"] == args.bucket:
                print(f"{row['id']:30} {row['mechanism']:18} {row['title'][:70]}")
        return 0

    print(f"{'family':20} {'total':>6} {'auto':>6} {'param':>6} {'expl':>6} {'unfix':>6} {'review':>7}")
    print("-" * 66)
    for family, counts in sorted(per_family.items(), key=lambda kv: -kv[1]["unfixed"]):
        print(f"{family:20} {counts['total']:6} {counts['auto']:6} {counts['params']:6} "
              f"{counts['explained']:6} {counts['unfixed']:6} {counts['review']:7}")
    print("-" * 66)
    print(f"{'TOTAL':20} {totals['total']:6} {totals['auto']:6} {totals['params']:6} "
          f"{totals['explained']:6} {totals['unfixed']:6} {totals['review']:7}")
    print()
    for bucket in ("unfixed", "explained", "review"):
        subset = [r for r in rows if r["bucket"] == bucket]
        by_mech = Counter(r["mechanism"] for r in subset)
        print(f"{bucket.upper()} by mechanism ({len(subset)}):")
        for name, count in by_mech.most_common():
            families = sorted({r["family"] for r in subset if r["mechanism"] == name})
            print(f"  {name:18} {count:4}   {', '.join(families[:6])}"
                  + (" ..." if len(families) > 6 else ""))
        print()

    if args.markdown:
        lines = ["# Benchmark hardening backlog", "",
                 f"Total rules **{totals['total']}** - auto **{totals['auto']}**, "
                 f"params **{totals['params']}**, explained **{totals['explained']}**, "
                 f"unfixed **{totals['unfixed']}**, review **{totals['review']}**.", ""]
        for bucket, heading in (("unfixed", "Unfixed - the audit scores it, nothing fixes it"),
                                ("explained", "Not a setting - scored, no fix, and why"),
                                ("review", "Review - the document reports it for review")):
            lines += [f"## {heading}", ""]
            groups = OrderedDict()
            for row in rows:
                if row["bucket"] == bucket:
                    groups.setdefault(row["family"], []).append(row)
            for family, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
                lines += [f"### {LABEL.get(family, family)} - {len(items)}", ""]
                for row in items:
                    lines.append(f"- `{row['id']}` [{row['mechanism']}] {row['title']}")
                    if row.get("reason"):
                        lines.append(f"  - {row['reason']}")
                lines.append("")
        Path(args.markdown).write_text("\n".join(lines), encoding="utf-8")
        print(f"written {args.markdown}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
