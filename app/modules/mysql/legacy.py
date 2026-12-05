"""
Rules for the MySQL 5.6 and 5.7 documents.

Those documents number about eighty controls that the 8.0/8.4/9.7 documents
kept in essence but renumbered in sections 2 and 7 (a 5.7 control at 2.8 is a
8.0 control at 2.11) and renamed. Each edition therefore has its own inventory
(audit/cis_5_6.py, audit/cis_5_7.py) whose ``key`` is the id the newer rule
set gives the same control: the check, evidence and remediation are shared and
only the number, title, level and Automated/Manual status come from the 5.x
document. The handful of controls only the 5.x documents carry (the 5.x audit
plugin variables, sql_mode's NO_AUTO_CREATE_USER, the validate_password
policy, have_ssl) are implemented here.

A control the document calls Manual is reported for review with the host's
current value as evidence and never scored.
"""

from dataclasses import replace
from typing import Dict, List

from app.modules.benchmark.rules import BenchmarkRule

from . import rules as R

V = ["MYSQL_VARS"]


def _new(severity, check, evidence, remediation, sections=V) -> BenchmarkRule:
    """A rule only the 5.x documents carry; the id, number, title and level are
    filled in from the edition's inventory."""
    return BenchmarkRule(id="", section="", title="", severity=severity, level="L1",
                         check_fn=check, evidence_fn=evidence, remediation=remediation,
                         description="", manual=False, data_sections=list(sections), source="CIS")


def _var_show(name):
    def evidence(d):
        value = R.var(d, name)
        return f"{name} = {value if value is not None else 'not reported by this server'}"
    return evidence


def _in(d, name, allowed) -> bool:
    return str(R.var(d, name, "")).upper() in allowed


NEW: Dict[str, BenchmarkRule] = {
    # The validate_password policy the 5.x documents print as a table of
    # recommended values (14 characters, STRONG, one of each character class).
    "5X-PASSWORD": _new(
        "high",
        lambda d: (int(R.var(d, "validate_password_length", 0) or 0) >= 14
                   and str(R.var(d, "validate_password_policy", "")).upper() == "STRONG"
                   and int(R.var(d, "validate_password_mixed_case_count", 0) or 0) >= 1
                   and int(R.var(d, "validate_password_number_count", 0) or 0) >= 1
                   and int(R.var(d, "validate_password_special_char_count", 0) or 0) >= 1),
        lambda d: "; ".join(f"{n} = {R.var(d, n, 'not set')}" for n in (
            "validate_password_length", "validate_password_policy", "validate_password_mixed_case_count",
            "validate_password_number_count", "validate_password_special_char_count")),
        "plugin-load=validate_password.so; SET PERSIST validate_password_length=14; "
        "SET PERSIST validate_password_policy='STRONG'; and one of each character class."),
    "5X-SQL-MODE": _new(
        "medium",
        lambda d: "NO_AUTO_CREATE_USER" in str(R.var(d, "sql_mode", "")).upper(),
        _var_show("sql_mode"),
        "Add NO_AUTO_CREATE_USER to sql_mode in the option file and restart mysqld."),
    "5X-LOG-WARNINGS": _new(
        "medium",
        lambda d: str(R.var(d, "log_warnings", "")) == "2",
        _var_show("log_warnings"),
        "log_warnings=2 in the option file (aborted connections and access-denied errors are logged)."),
    "5X-AUDIT-CONN": _new(
        "medium",
        lambda d: _in(d, "audit_log_connection_policy", ("ERRORS", "ALL")),
        _var_show("audit_log_connection_policy"),
        "SET PERSIST audit_log_connection_policy='ALL' (with the audit_log plugin loaded)."),
    "5X-AUDIT-EXCLUDE": _new(
        "medium",
        lambda d: not str(R.var(d, "audit_log_exclude_accounts", "") or "").strip(),
        _var_show("audit_log_exclude_accounts"),
        "SET PERSIST audit_log_exclude_accounts=NULL."),
    "5X-AUDIT-INCLUDE": _new(
        "medium",
        lambda d: not str(R.var(d, "audit_log_include_accounts", "") or "").strip(),
        _var_show("audit_log_include_accounts"),
        "SET PERSIST audit_log_include_accounts=NULL."),
    "5X-AUDIT-POLICY": _new(
        "medium",
        lambda d: _in(d, "audit_log_policy", ("LOGINS", "ALL")),
        _var_show("audit_log_policy"),
        "SET PERSIST audit_log_policy='LOGINS' (or ALL)."),
    "5X-AUDIT-ALL": _new(
        "medium",
        lambda d: (_in(d, "audit_log_connection_policy", ("ALL",))
                   and _in(d, "audit_log_statement_policy", ("ALL",)))
        or _in(d, "audit_log_policy", ("ALL",)),
        lambda d: (f"audit_log_connection_policy = {R.var(d, 'audit_log_connection_policy', 'not set')}, "
                   f"audit_log_statement_policy = {R.var(d, 'audit_log_statement_policy', 'not set')}, "
                   f"audit_log_policy = {R.var(d, 'audit_log_policy', 'not set')}"),
        "Log both connections and statements: SET PERSIST audit_log_policy='ALL'."),
    "5X-OLD-PASSWORDS": _new(
        "high",
        lambda d: str(R.var(d, "old_passwords", "")) not in ("1", "2"),
        _var_show("old_passwords"),
        "old_passwords=0 in the option file so new passwords use the current hash."),
    # The document's Audit line reads "ensure the Value field is not set to ON",
    # but its title, rationale and remediation all want secure_auth=ON (it
    # refuses the pre-4.1 password format); this check follows the control.
    "5X-SECURE-AUTH": _new(
        "medium",
        lambda d: str(R.var(d, "secure_auth", "")).upper() in ("ON", "1", "TRUE"),
        _var_show("secure_auth"),
        "secure_auth=ON in the option file (accounts with mysql_old_password cannot log in)."),
    "5X-HAVE-SSL": _new(
        "high",
        lambda d: str(R.var(d, "have_ssl", R.var(d, "have_openssl", ""))).upper() == "YES",
        lambda d: f"have_ssl = {R.var(d, 'have_ssl', 'not set')}, have_openssl = "
                  f"{R.var(d, 'have_openssl', 'not set')}",
        "Build or configure the server with TLS (ssl_cert, ssl_key in the option file)."),
    # 9.5 in the 5.7 document: no replication account may use a wildcard host.
    "9.5": _new(
        "medium",
        lambda d: not [u for u in R.users(d) if R.is_replication_account(u) and u.get("host") == "%"],
        lambda d: "replication accounts with a wildcard host: " + R._names(
            R.account(u) for u in R.users(d) if R.is_replication_account(u) and u.get("host") == "%"),
        "Give each replication account the slave's own address instead of '%'.",
        sections=["MYSQL_USERS"]),
}


def build_rules(edition) -> List[BenchmarkRule]:
    """One rule per control the edition's document carries, in its own numbering."""
    base = {r.id.split("-", 1)[1]: r for r in R.base_rules("8.0")}
    out: List[BenchmarkRule] = []
    for sec, key, level, manual, title in edition.CONTROLS:
        src = base.get(key) or NEW.get(key)
        if src is None:
            raise KeyError(f"{edition.BENCHMARK} {sec} names key {key}, which has no check")
        out.append(replace(src, id=f"MYSQL-{key}", section=sec, title=title, description=title,
                           level=level, manual=manual))
    return out
