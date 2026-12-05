"""The MongoDB rule set against the benchmark document it names.

The 6.0, 7.0 and 8.0 documents share one numbering with 23 controls; an earlier
rule set used a different numbering with 27, so the module has to be held to the
document's own list or it scores a host against controls the document does not
contain.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.modules.mongodb.audit.rules import build_all_mongodb_cis_rules  # noqa: E402

# Read from CIS MongoDB Benchmark v2.0.0 (the 6.0 and 7.0 documents carry the
# same list), in document order.
DOCUMENT = [
    "1.1", "2.1", "2.2", "2.3",
    "3.1", "3.2", "3.3", "3.4", "3.5",
    "4.1", "4.2", "4.3", "4.4", "4.5",
    "5.1", "5.2", "5.3", "5.4",
    "6.1", "6.2", "6.3",
    "7.1", "7.2",
]


def _rules():
    return build_all_mongodb_cis_rules()


def test_the_rule_set_is_the_documents_23_controls():
    assert [r.section for r in _rules()] == DOCUMENT


def test_rule_ids_are_unique():
    ids = [r.id for r in _rules()]
    assert len(ids) == len(set(ids))


def test_each_control_keeps_the_documents_level():
    """Levels read from the document: 2.3, 3.5, 4.1, 4.4, 4.5, 5.2, 5.3, 5.4,
    6.2 and 6.3 are Level 2; every other control is Level 1."""
    level2 = {"2.3", "3.5", "4.1", "4.4", "4.5", "5.2", "5.3", "5.4", "6.2", "6.3"}
    for rule in _rules():
        expected = "L2" if rule.section in level2 else "L1"
        assert rule.level == expected, rule.section


def test_legacy_tls_control_reads_the_disabled_protocols():
    from app.modules.mongodb.audit.rules import _legacy_tls_disabled
    from app.modules.benchmark.rules import assemble

    good = assemble({"CONFIG_FILE": "net:\n  tls:\n    mode: requireTLS\n"
                                    "    disabledProtocols: TLS1_0,TLS1_1\n"})
    bad = assemble({"CONFIG_FILE": "net:\n  tls:\n    mode: requireTLS\n"
                                   "    disabledProtocols: TLS1_0\n"})
    assert _legacy_tls_disabled(good) is True
    assert _legacy_tls_disabled(bad) is False


def test_least_privilege_reads_the_admin_scoped_roles():
    from app.modules.mongodb.audit.rules import _no_admin_scoped_roles
    from app.modules.benchmark.rules import assemble

    good = assemble({"USERS_LIST": '[{ "_id" : "app.users", "user" : "app", '
                                   '"roles" : [ { "role" : "readWrite", "db" : "shop" } ] }]'})
    bad = assemble({"USERS_LIST": '[{ "_id" : "admin.ops", "user" : "ops", '
                                  '"roles" : [ { "role" : "userAdminAnyDatabase", "db" : "admin" } ] }]'})
    assert _no_admin_scoped_roles(good) is True
    assert _no_admin_scoped_roles(bad) is False


def test_each_control_keeps_the_documents_status():
    """The documents mark 1.1, 3.1-3.5, 4.5, 5.2, 6.2, 6.3, 7.1 and 7.2 Manual and
    score the other eleven."""
    manual = {"1.1", "3.1", "3.2", "3.3", "3.4", "3.5", "4.5", "5.2", "6.2", "6.3", "7.1", "7.2"}
    for rule in _rules():
        assert rule.manual == (rule.section in manual), rule.section


def test_manual_controls_are_reported_not_scored():
    from app.modules.benchmark.rules import assemble
    from app.modules.mongodb.audit.rules import evaluate_compliance

    report = evaluate_compliance(assemble({"BUILD_INFO": "version: 7.0.5\n"}), _rules())
    assert report["summary"]["total_rules_scored"] == 11
    assert report["summary"]["manual_checks"] == 12
    manual = [f for f in report["findings"] if f.get("manual")]
    assert len(manual) == 12 and all("Collected evidence:" in f["evidence"] for f in manual)


def test_the_session_names_the_document_of_the_hosts_release():
    from app.modules.benchmark.rules import assemble
    from app.modules.mongodb.audit.rules import benchmark_for

    for version, label in (("6.0.14", "CIS MongoDB 6 Benchmark v1.1.0"),
                           ("7.0.5", "CIS MongoDB 7 Benchmark v2.0.0"),
                           ("8.0.3", "CIS MongoDB 8 Benchmark v2.0.0")):
        assert benchmark_for(assemble({"BUILD_INFO": f"version: {version}\n"})) == label, version
    newer = benchmark_for(assemble({"BUILD_INFO": "version: 9.0.0\n"}))
    assert newer.startswith("CIS MongoDB 8 Benchmark v2.0.0") and "newer than the document" in newer
