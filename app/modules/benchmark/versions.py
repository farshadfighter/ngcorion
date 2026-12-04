"""
The benchmark editions one family supports, and the controls that differ between them.

Windows Server has had this from the start: a gate per version, a rule set per
version, and a declared delta (`_VERSION_DROP`) for a control a version does not
carry. Every other family used one shared set, so a PostgreSQL 17 host, a MySQL 8.4
host and a MariaDB 11.4 host were scored against whatever edition the rules happened
to be written for - and the session named that edition as if it were their own.

An `Edition` makes the same thing possible everywhere:

    EDITIONS = (
        Edition("8.0", "CIS MySQL 8.0 Benchmark v1.1.0", major=8, minor=0),
        Edition("8.4", "CIS MySQL 8.4 Benchmark v1.0.0", major=8, minor=4,
                drop={"1.4"},            # a control 8.4 removed
                add=({"2.9"}, _rule_2_9)),  # a control only 8.4 carries
    )

`resolve` picks the edition for the host's own release, `apply` drops and adds the
controls that edition's delta names, and `label_for` is what the session records.
A host below the oldest edition is refused with its own version, not silently scored
against a document written for a different release.
"""

import re
from dataclasses import dataclass, replace
from typing import FrozenSet, Iterable, List, Optional, Sequence, Tuple

from .rules import BenchmarkRule


def release_numbers(text: str) -> Tuple[int, int, int]:
    """"8.0.36-0ubuntu0.22.04.1" -> (8, 0, 36); "16.2" -> (16, 2, 0)."""
    m = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text or "")
    if not m:
        return (0, 0, 0)
    return (int(m.group(1) or 0), int(m.group(2) or 0), int(m.group(3) or 0))


@dataclass(frozen=True)
class Edition:
    """One benchmark edition a family supports.

    `major`/`minor` are the product release the edition covers (the first release of
    that line). `drop` names the sections this edition does not carry; `add` names the
    sections only it carries, with the rules that implement them.
    """

    key: str
    label: str
    major: int
    minor: int = 0
    drop: FrozenSet[str] = frozenset()
    add: Tuple[Tuple[str, Sequence[BenchmarkRule]], ...] = ()
    # Controls the edition carries with a different profile level or a different
    # automated/manual designation: (section or id, {"level": ..., "manual": ...}).
    changes: Tuple[Tuple[str, dict], ...] = ()

    @property
    def order(self) -> Tuple[int, int]:
        return (self.major, self.minor)


def resolve(editions: Sequence[Edition], release: Tuple[int, int, int]) -> Optional[Edition]:
    """The edition for a release: the highest one whose line is not newer than it."""
    major, minor, _patch = release
    eligible = [e for e in editions if e.order <= (major, minor)]
    return max(eligible, key=lambda e: e.order) if eligible else None


def oldest(editions: Sequence[Edition]) -> Optional[Edition]:
    return min(editions, key=lambda e: e.order) if editions else None


def apply_edition(edition: Edition, rules: Iterable[BenchmarkRule]) -> List[BenchmarkRule]:
    """The edition's rule set: the shared rules minus what it does not carry, plus
    what only it carries, with the edition's own profile level and designation on
    the controls it changed."""
    changes = {key: dict(values) for key, values in edition.changes}
    out = []
    for rule in rules:
        if rule.section in edition.drop or rule.id in edition.drop:
            continue
        change = changes.get(rule.section) or changes.get(rule.id)
        out.append(replace(rule, **change) if change else rule)
    seen = {r.id for r in out}
    for _section, added in edition.add:
        for rule in added:
            if rule.id not in seen:
                out.append(rule)
                seen.add(rule.id)
    return out


def label_for(edition: Optional[Edition], release: Tuple[int, int, int], family: str) -> str:
    """The benchmark recorded on the session.

    An edition the family supports is named plainly. A release newer than the newest
    edition is still scored against it, and the label says which release the host runs
    so the report does not imply the host was measured against its own document.
    """
    if edition is None:
        return f"{family} (no edition covers this release)"
    if (release[0], release[1]) > edition.order:
        return (f"{edition.label}; the host runs {release[0]}.{release[1]}, newer than the "
                f"edition")
    return edition.label


def parse_editions(declaration: Iterable[dict]) -> Tuple[Edition, ...]:
    """Turn a plain declaration (as a module may keep it in a table) into Editions."""
    return tuple(Edition(**d) for d in declaration)
