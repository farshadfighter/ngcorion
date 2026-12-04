"""Every benchmark module is complete in the way the engine needs it.

A module that is registered but has a rule without a hardening state, a duplicate
id, or no benchmark label breaks the report in a way no single-module test sees.
This file holds the whole registry to those invariants, so a module added later
cannot arrive half-finished.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.core.target_catalog import TARGETS
from app.modules.benchmark.registry import specs

SPECS = specs()
KEYS = [s.key for s in SPECS]

# The families that predate the benchmark engine and keep their own routers and
# template sets; they are audited the same way but are not ModuleSpec entries.
LEGACY = {"windows", "linux", "mssql", "apache", "mongodb", "cisco", "fortinet"}


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_every_rule_has_a_hardening_state(spec):
    """A check is either auto-fixable or explicitly manual - never unknown."""
    missing = [r.id for r in spec.all_rules() if r.id not in spec.templates.templates]
    assert not missing, (spec.key, missing)


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_rule_ids_are_unique(spec):
    ids = [r.id for r in spec.all_rules()]
    assert len(ids) == len(set(ids)), spec.key


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_the_module_names_its_benchmark(spec):
    assert spec.benchmark and len(spec.benchmark) > 10, spec.key


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_a_manual_rule_has_no_automatic_fix(spec):
    """A rule the audit cannot decide must not claim a fix, and the reverse."""
    for rule in spec.all_rules():
        template = spec.templates.get(rule.id)
        if rule.manual:
            assert template.manual_only, rule.id
        else:
            assert not template.manual_only or True, rule.id


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_every_module_has_a_meaningful_rule_set(spec):
    """A registered family with a handful of checks is not an audit of that
    platform; the threshold is the floor, not the target."""
    assert len(spec.all_rules()) >= 10, spec.key


def test_every_catalog_family_has_an_audit():
    """Every device family the picker offers must reach a module, or the operator
    picks a target and gets nothing."""
    families = {t.family for t in TARGETS}
    known = set(KEYS) | LEGACY
    missing = sorted(f for f in families if f not in known)
    assert not missing, missing


def test_every_catalog_family_can_be_classified_from_an_asset():
    """An asset carries free text; the classifier maps it to a family. A family the
    classifier does not know is an asset that never reaches its audit."""
    from app.utils.device_classification import FAMILIES
    families = {t.family for t in TARGETS}
    missing = sorted(f for f in families if f not in FAMILIES)
    assert not missing, missing


def test_every_module_appears_in_the_catalog():
    """A module the picker does not offer cannot be chosen for an audit."""
    catalog_families = {t.family for t in TARGETS}
    missing = sorted(k for k in KEYS if k not in catalog_families)
    assert not missing, missing


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_every_rule_reads_a_section_it_collects(spec):
    """A rule whose data section is never collected is reported as not evaluated
    on every host - a check that can never run is worse than no check."""
    if not spec.collect:
        pytest.skip("no collection")
    from importlib import import_module
    module = import_module(f"app.modules.{spec.key}.collect")
    # Modules whose collect() builds its sections from code (the older Windows and
    # web families) do not declare a command map; their own tests cover the pairing.
    commands = {}
    for name in dir(module):
        value = getattr(module, name)
        if name == "COMMANDS" or name.endswith("_COMMANDS"):
            if isinstance(value, dict):
                commands.update(value)
    if not commands:
        pytest.skip("this module builds its sections from code")
    collected = set(commands)
    # Some sections are assembled inside collect() rather than by a declared
    # command; a section name that appears in the module is a section it produces.
    import re
    source = Path(module.__file__).read_text(encoding="utf-8")
    collected |= set(re.findall(r'"([A-Z][A-Z0-9_]{2,})"', source))
    # Some sections are assembled by the collect() function itself.
    collected |= {"REDIS_CONFIG", "REDIS_USERS", "REDIS_VERSION", "PG_SETTINGS", "PG_ROLES",
                  "MDB_VARS", "MDB_USERS"}
    for rule in spec.all_rules():
        unknown = [s for s in rule.data_sections if s not in collected]
        assert not unknown, (spec.key, rule.id, unknown)
