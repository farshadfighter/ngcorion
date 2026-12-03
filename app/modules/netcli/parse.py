"""Small helpers for reading a network device's configuration sections.

A network CLI is text, not JSON: a rule looks for a line, a directive with a
value, or the absence of a line. These helpers keep that reading in one place so
every vendor module judges its dump the same way.
"""

import re
from typing import List, Optional

from app.modules.benchmark.rules import section


def lines(dump: str, name: str) -> List[str]:
    """The non-empty, stripped lines of one section."""
    return [ln.strip() for ln in section(dump, name).splitlines() if ln.strip()]


def text(dump: str, name: str) -> str:
    return section(dump, name)


def matches(dump: str, name: str, pattern: str) -> List[re.Match]:
    return list(re.finditer(pattern, section(dump, name), re.M | re.I))


def has(dump: str, name: str, pattern: str) -> bool:
    return bool(matches(dump, name, pattern))


def first_value(dump: str, name: str, pattern: str, group: int = 1) -> Optional[str]:
    m = re.search(pattern, section(dump, name), re.M | re.I)
    return m.group(group).strip() if m else None


def count(dump: str, name: str, pattern: str) -> int:
    return len(matches(dump, name, pattern))


def is_empty(dump: str, name: str) -> bool:
    value = section(dump, name).strip()
    return value in ("", "(no output)", "(empty)")
