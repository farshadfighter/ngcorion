"""
Turning an organisation's benchmark into rules for the audit engine.

A custom check is one regular expression over one collected section. It becomes a
normal BenchmarkRule, so it is scored, filtered by level, shown in the report and
counted in the session exactly like a standard check - and a section that was not
collected is reported as not evaluated, never as compliant.
"""

import re
from typing import Iterable, List, Optional

from sqlalchemy.orm import Session

from app.models.custom_benchmark import (EXPECT_ABSENT, EXPECTATIONS, LEVELS,
                                         SEVERITIES, CustomBenchmark)
from app.modules.benchmark.rules import BenchmarkRule, section

_SECTION_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,59}$")


class CheckError(ValueError):
    """A custom check that cannot be turned into a rule (bad regex, section or expectation)."""


def validate_check(*, section_name: str, pattern: str, expectation: str, severity: str,
                   level: str) -> None:
    """Reject a check that would fail at audit time instead of at save time."""
    if not _SECTION_NAME.match(section_name or ""):
        raise CheckError("The section name must be an upper-case token such as K8S_RBAC.")
    if expectation not in EXPECTATIONS:
        raise CheckError(f"Expectation must be one of {', '.join(EXPECTATIONS)}.")
    if severity not in SEVERITIES:
        raise CheckError(f"Severity must be one of {', '.join(SEVERITIES)}.")
    if level not in LEVELS:
        raise CheckError(f"Level must be one of {', '.join(LEVELS)}.")
    if not (pattern or "").strip():
        raise CheckError("A check needs a pattern.")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise CheckError(f"The pattern is not a valid regular expression: {exc}") from exc


def active_benchmarks(db: Session, device_type: str) -> List[CustomBenchmark]:
    return (db.query(CustomBenchmark)
            .filter(CustomBenchmark.device_type == device_type, CustomBenchmark.is_active.is_(True))
            .order_by(CustomBenchmark.name)
            .all())


def _rule(benchmark: CustomBenchmark, check) -> BenchmarkRule:
    try:
        regex = re.compile(check.pattern, re.M | re.I)
    except re.error:
        # A row saved before validation existed must not stop an audit.
        regex = re.compile(r"(?!)")

    def check_fn(dump: str, regex=regex, check=check) -> bool:
        found = bool(regex.search(section(dump, check.section_name)))
        return not found if check.expectation == EXPECT_ABSENT else found

    def evidence_fn(dump: str, regex=regex, check=check) -> str:
        text = section(dump, check.section_name)
        m = regex.search(text)
        if m:
            line_start = text.rfind("\n", 0, m.start()) + 1
            line_end = text.find("\n", m.end())
            line = text[line_start:line_end if line_end != -1 else len(text)]
            return f"{check.section_name}: {line.strip()[:200]}"
        return f"{check.section_name}: pattern not found"

    return BenchmarkRule(
        id=f"CBM{benchmark.id}-{check.check_id}",
        section=check.section or check.check_id,
        title=check.title,
        severity=check.severity,
        level=check.level,
        check_fn=check_fn,
        evidence_fn=evidence_fn,
        remediation=check.remediation or "Meet the organisation's own requirement.",
        description=check.title,
        manual=bool(check.manual),
        data_sections=[check.section_name],
        source=f"Custom: {benchmark.label}",
    )


def rules_for_device_type(db: Optional[Session], device_type: str) -> List[BenchmarkRule]:
    """The organisation's rules for one family; empty when there is no database
    session or no active benchmark."""
    if db is None:
        return []
    rules: List[BenchmarkRule] = []
    for benchmark in active_benchmarks(db, device_type):
        rules.extend(_rule(benchmark, check) for check in benchmark.checks)
    return rules


def benchmark_label(benchmarks: Iterable[CustomBenchmark]) -> str:
    return "; ".join(b.label for b in benchmarks)
