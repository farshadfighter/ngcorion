"""Every benchmark module is complete in the way the engine needs it.

A module that is registered but has a rule without a hardening state, a duplicate
id, or no benchmark label breaks the report in a way no single-module test sees.
This file holds the whole registry to those invariants, so a module added later
cannot arrive half-finished.
"""
import json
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
LEGACY = {"windows", "linux", "mssql", "apache", "mongodb", "cisco", "fortinet", "tomcat"}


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
def test_a_rule_the_audit_reports_for_review_still_verifies_its_fix(spec):
    """`manual` means the document asks an auditor to decide the control, not that
    the product cannot fix it: NGINX marks every control Manual and still has a
    remediation for each. What a manual rule cannot do is confirm the fix, because
    the audit skips it. So its template has to carry a verification of its own, or
    the engine's fallback - the collected dump now shows the lines the fix wrote.
    """
    for rule in spec.all_rules():
        if not rule.manual:
            continue
        template = spec.templates.get(rule.id)
        if template is None or template.manual_only:
            continue
        assert template.description, rule.id
        assert (template.verify_statements or template.verify_expect
                or template.verify_absent or template.verify_by_reaudit), rule.id


# The controls the audit scores but the product cannot fix yet. The list may only
# shrink: a rule added later must arrive with a fix, and a rule that gains one must
# leave the list in the same change. `python3 -I scripts/benchmark_coverage.py
# --write-baseline tests/benchmark_backlog.json` records the current set.
BACKLOG = Path(__file__).with_name("benchmark_backlog.json")


def _module(spec):
    """The family's hardening module, which carries its NOT_A_SETTING table."""
    import importlib
    package = spec.collect.__module__.rsplit(".", 1)[0]
    return sys.modules.get(package + ".hardening") or importlib.import_module(package + ".hardening")


def _explained(spec):
    return set(getattr(_module(spec), "NOT_A_SETTING", {}) or ())


def _unfixed():
    """Rules the audit scores (not manual) whose template offers no fix and whose
    module does not say why it cannot have one."""
    return {rule.id for spec in SPECS for rule in spec.all_rules()
            if not rule.manual and not spec.templates.has_fix(rule.id)
            and rule.id not in _explained(spec)}


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_a_control_that_is_not_a_setting_says_so(spec):
    """A scored control with no fix is a defect until the module explains why it
    cannot be fixed - and the explanation must be a reason, not a placeholder."""
    table = getattr(_module(spec), "NOT_A_SETTING", None)
    if table is None:
        return
    for check_id, reason in table.items():
        assert isinstance(reason, str) and len(reason) >= 20, (spec.key, check_id, "say why")


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_an_explanation_is_removed_once_the_control_has_a_fix(spec):
    """The table is a ratchet too: a control that gained a fix, or that the
    document now reports for review, is no longer "not a setting"."""
    stale = sorted(cid for cid in _explained(spec)
                   if spec.templates.has_fix(cid)
                   or next((r.manual for r in spec.all_rules() if r.id == cid), False))
    assert not stale, f"{spec.key} still lists these as not-a-setting: {stale}"


def test_no_scored_rule_is_left_without_a_fix():
    """Every control the audit scores must have a remediation the product can run.
    The backlog file is the list still owed - it is a ratchet, not an exemption."""
    known = set(json.loads(BACKLOG.read_text(encoding="utf-8")))
    current = _unfixed()
    new = sorted(current - known)
    assert not new, f"scored rules with no fix: {new}"
    fixed = sorted(known - current)
    assert not fixed, (f"these rules now have a fix - remove them from "
                       f"{BACKLOG.name}: {fixed}")


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_no_fix_is_replaced_by_a_later_registration(spec):
    """A second registration for the same control replaces the first without a
    word. Picking a better entry than the manual one is how a module is built, so
    manual-then-fix is expected; a *fix* that gets replaced loses its statements
    unless the module says the replacement is deliberate (``REPLACEMENTS``). The
    source-order test below only sees ``check_id="..."``; a helper that takes the
    id as its first argument hid the MariaDB binary-log fix from it, which is why
    this one looks at what was actually registered."""
    declared = set(getattr(spec.templates, "declared_replacements", frozenset()))
    lost = [cid for cid, previous_was_manual in spec.templates.replaced
            if not previous_was_manual and cid not in declared]
    assert not lost, (
        f"{spec.key} registers a fix and then replaces it, so the first one never "
        f"runs: {sorted(lost)}")


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_a_fix_is_never_overridden_by_a_later_manual_registration(spec):
    """``TemplateSet.templates`` is a plain dict, so a ``TEMPLATES.manual()`` line
    placed after the fix for the same control silently replaces it: the control
    goes back to "review" and its statements are gone. Nothing in the code says
    so, so the check is on the source order of the registrations."""
    import re
    package = spec.collect.__module__.rsplit(".", 1)[0].replace(".", "/")
    source = Path(__file__).resolve().parent.parent / package / "hardening.py"
    if not source.exists():
        return
    fix = re.compile(r'check_id="([^"]+)"')
    manual = re.compile(r'TEMPLATES\.manual\(\s*"([^"]+)"')
    last: dict = {}
    offenders = []
    for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
        for match in fix.finditer(line):
            last[match.group(1)] = ("fix", number)
        for match in manual.finditer(line):
            check_id = match.group(1)
            if last.get(check_id, ("", 0))[0] == "fix":
                offenders.append(f"{source.parent.name}:{number} {check_id}")
            last[check_id] = ("manual", number)
    assert not offenders, f"a fix registered earlier is replaced by a manual entry: {offenders}"


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_every_declared_parameter_is_registered(spec):
    """``params_for`` silently drops a name the module never registered, so the
    operator is not asked for it and its placeholder reaches the device as text."""
    unknown = sorted({name for t in spec.templates.templates.values() for name in t.parameters
                      if name not in spec.templates.params})
    assert not unknown, f"{spec.key} declares parameters it never registers: {unknown}"


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_a_parameter_example_is_accepted_by_the_rule_that_reads_it(spec):
    """The example the form shows is a value the field must accept. IIS offered
    ``C:\\logs\\iis`` while its own rule refused every backslash, so the field could
    not be filled and the control could not run."""
    problems = []
    for name, meta in spec.templates.params.items():
        for example in (meta.default, meta.placeholder):
            if not example:
                continue
            for check_id, template in spec.templates.templates.items():
                if name not in template.parameters:
                    continue
                error = spec.templates.validate(check_id, {name: str(example)})
                if error:
                    problems.append(f"{check_id} {name}: {error}")
    assert not problems, f"{spec.key} shows an example it then refuses: {problems}"


def _sample(meta):
    """A value the parameter accepts, to render the fix the way a run would."""
    import re
    if meta.options:
        return meta.options[0]
    if meta.input_type == "number":
        low = meta.min_value if meta.min_value is not None else 10
        high = meta.max_value if meta.max_value is not None else 10 ** 6
        return str(int(min(max(low, 100), high)))
    candidates = [meta.placeholder, "SamplePass123", "sample_name", "sample-value",
                  "10.0.0.1", "/etc/sample.conf", "03:30", "A" * 64, "$9$samplehash0001",
                  "CN=sample"]
    for candidate in candidates:
        if candidate and (not meta.validation or re.fullmatch(meta.validation, candidate)):
            return candidate
    return ""


def _values(spec, check_id):
    """The parameters of one fix, each set to a value its own rule accepts."""
    values = {}
    for meta in spec.templates.params_for(check_id):
        value = _sample(meta)
        if spec.templates.validate(check_id, {meta.name: value}) is None:
            values[meta.name] = value
        elif meta.default is not None:
            values[meta.name] = meta.default
    return values


@pytest.mark.parametrize("spec", SPECS, ids=KEYS)
def test_a_rendered_fix_has_no_placeholder_left(spec):
    """A statement that still carries ``{NAME}`` after the run would send the
    placeholder to the device: IIS wrote the literal ``{IIS_LOG_PATH}`` into the
    log-file setting and then read it back as compliant. Rendering with every
    declared parameter supplied is what a real run does."""
    import re
    problems = []
    for check_id, template in spec.templates.templates.items():
        if template.manual_only or not template.statements:
            continue
        values = _values(spec, check_id)
        text = "\n".join(spec.templates.statements(check_id, values)
                         + spec.templates.verify_statements(check_id, values))
        left = sorted(set(re.findall(r"\{([A-Z][A-Z0-9_]{2,})\}", text)) - set(values))
        if left:
            problems.append(f"{check_id}: {left}")
    assert not problems, f"{spec.key} renders with placeholders left: {problems}"


# The families whose fixes run as a shell script on the host, and the prefixes
# that hand a statement to the database client instead.
SHELL_FAMILIES = {"docker", "nginx", "mysql", "mariadb", "kubernetes", "esxi", "pfsense"}
PREFIXED = ("SQL:", "REDIS:", "REDIS_CHECK:", "REDIS_ACLCHECK:")
SHELL_SPECS = [s for s in SPECS if s.key in SHELL_FAMILIES]


@pytest.mark.parametrize("spec", SHELL_SPECS, ids=[s.key for s in SHELL_SPECS])
def test_a_shell_fix_is_a_script_the_shell_can_parse(spec):
    """A rendered script that the shell refuses to parse fails on the host before
    it changes anything - a quoting mistake that no unit test of the strings sees.
    ``bash -n`` parses without running, which is the one live check available
    without a device."""
    import shutil
    import subprocess
    if not shutil.which("bash"):
        pytest.skip("no bash")
    problems = []
    for check_id, template in spec.templates.templates.items():
        if template.manual_only or not template.statements:
            continue
        values = _values(spec, check_id)
        for statement in spec.templates.statements(check_id, values):
            if statement.startswith(PREFIXED):
                continue
            parsed = subprocess.run(["bash", "-n"], input=statement, text=True,
                                    capture_output=True)
            if parsed.returncode != 0:
                first = (parsed.stderr.strip().splitlines() or ["?"])[0]
                problems.append(f"{check_id}: {first}")
    assert not problems, f"{spec.key} builds a script the shell rejects: {problems}"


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
