"""A family scores a host against the benchmark edition that host's release belongs to.

Windows Server has done this from the start. These tests hold the general mechanism
(app/modules/benchmark/versions.py) and the families that now declare editions to the
same behaviour: the right edition is resolved, its delta is applied, its label is what
the session records, and a release newer than the newest edition says so instead of
implying the host was measured against its own document.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.registry import specs
from app.modules.benchmark.rules import assemble
from app.modules.benchmark.versions import (Edition, apply_edition, label_for, oldest, release_numbers,
                                            resolve)

SPECS = {s.key: s for s in specs()}
WITH_EDITIONS = sorted(k for k, s in SPECS.items() if s.editions)


# ── the mechanism ─────────────────────────────────────────────────────────

def test_release_numbers_read_the_shapes_the_products_print():
    assert release_numbers("8.0.36-0ubuntu0.22.04.1") == (8, 0, 36)
    assert release_numbers("16.2") == (16, 2, 0)
    assert release_numbers("Oracle Database 19c Enterprise Edition") == (19, 0, 0)
    assert release_numbers("redis_version:7.2.4") == (7, 2, 4)
    assert release_numbers("") == (0, 0, 0)


def test_the_edition_is_the_highest_line_not_newer_than_the_release():
    editions = (Edition("8.0", "v8.0", 8, 0), Edition("8.4", "v8.4", 8, 4))
    assert resolve(editions, (8, 0, 36)).key == "8.0"
    assert resolve(editions, (8, 4, 1)).key == "8.4"
    assert resolve(editions, (8, 3, 9)).key == "8.0"


def test_a_release_below_every_edition_resolves_to_nothing():
    editions = (Edition("15", "v15", 15),)
    assert resolve(editions, (14, 11, 0)) is None
    assert oldest(editions).key == "15"


def test_a_dropped_section_leaves_the_set():
    editions = (Edition("23ai", "v23", 23, drop=frozenset({"2.9"})),)
    from app.modules.oracle import rules as R
    rules = apply_edition(editions[0], R.build_rules())
    assert all(r.section != "2.9" for r in rules)


def test_an_added_section_enters_the_set():
    from dataclasses import replace

    from app.modules.mariadb import rules as R
    base = R.build_rules()
    extra = replace(next(r for r in base if r.section == "2.11"), id="MDB-9.9", section="9.9")
    edition = Edition("11.4", "v11.4", 11, 4, add=(("9.9", (extra,)),))
    assert all(r.section != "9.9" for r in base)
    assert any(r.section == "9.9" for r in apply_edition(edition, base))


def test_a_newer_host_is_named_in_the_label():
    edition = Edition("8.4", "CIS MySQL 8.4", 8, 4)
    assert label_for(edition, (8, 4, 0), "MySQL") == "CIS MySQL 8.4"
    newer = label_for(edition, (9, 1, 0), "MySQL")
    assert newer.startswith("CIS MySQL 8.4") and "9.1" in newer and "newer" in newer


# ── the families that declare editions ───────────────────────────────────

def test_the_families_that_declare_editions():
    assert set(WITH_EDITIONS) == {"mysql", "mariadb", "postgresql", "redis", "oracle", "esxi",
                                  "panos", "sophos"}


@pytest.mark.parametrize("key", WITH_EDITIONS)
def test_every_edition_names_its_benchmark(key):
    spec = SPECS[key]
    for edition in spec.editions:
        assert edition.label and len(edition.label) > 15, (key, edition.key)
        assert "CIS" in edition.label or "Benchmark" in edition.label, (key, edition.key)


@pytest.mark.parametrize("key", WITH_EDITIONS)
def test_editions_are_in_release_order_and_unique(key):
    editions = SPECS[key].editions
    orders = [e.order for e in editions]
    assert orders == sorted(orders), key
    assert len({e.key for e in editions}) == len(editions), key


@pytest.mark.parametrize("key", WITH_EDITIONS)
def test_the_release_reader_understands_the_module_dump(key):
    """release_of is what turns the dump into an edition; it must answer on the
    module's own version section."""
    spec = SPECS[key]
    from importlib import import_module
    collect = import_module(f"app.modules.{key}.collect")
    commands = {}
    for name in dir(collect):
        value = getattr(collect, name)
        if name == "COMMANDS" or name.endswith("_COMMANDS"):
            if isinstance(value, dict):
                commands.update(value)
    version_section = getattr(collect, "VERSION_SECTION", None) or next(iter(commands))
    dump = assemble({version_section: "8.0.36"})
    release = spec.release_of(dump)
    assert isinstance(release, tuple) and len(release) == 3


@pytest.mark.parametrize("key", WITH_EDITIONS)
def test_a_dropped_or_added_section_has_a_hardening_state(key):
    """A delta that adds a control without a fix leaves it undefined."""
    spec = SPECS[key]
    base = {r.id: r for r in spec.all_rules()}
    for edition in spec.editions:
        for _section, added in edition.add:
            for rule in added:
                assert rule.id in spec.templates.templates, (key, rule.id)
        for section in edition.drop:
            assert section in {r.section for r in base.values()}, (key, section)


@pytest.mark.parametrize("key", WITH_EDITIONS)
def test_the_edition_delta_does_not_break_the_rule_set(key):
    spec = SPECS[key]
    for edition in spec.editions:
        rules = apply_edition(edition, spec.all_rules())
        assert rules, (key, edition.key)
        ids = [r.id for r in rules]
        assert len(ids) == len(set(ids)), (key, edition.key)
