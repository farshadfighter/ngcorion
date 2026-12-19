"""Offline PAN-OS catalogue check against both CIS benchmark documents.

Locks each edition's control set, level and manual flag to the JSON extract of
its own document. The module reports a small, named set of controls for manual
review although the 10 document marks them Automated; that set is listed in
rules.MANUAL_REVIEW, so any other drift fails here.
"""

import json
from pathlib import Path
import unittest

from app.modules.benchmark.versions import apply_edition
from app.modules.panos import rules as R

ROOT = Path(__file__).resolve().parents[1]
DOCS = {
    "10": ROOT / ".cis-extract/CIS_Palo_Alto_Firewall_10_Benchmark_v1.3.0.json",
    "11": ROOT / ".cis-extract/CIS_Palo_Alto_Firewall_11_Benchmark_v1.2.1.json",
}
BEYOND = {"0.1"}


def document(edition):
    return {row["section"]: row for row in json.loads(DOCS[edition.key].read_text())}


class TestPanOSCISReview(unittest.TestCase):
    def test_every_edition_matches_its_document(self):
        for edition in R.EDITIONS:
            doc = document(edition)
            catalog = {r.section: r for r in apply_edition(edition, R.build_rules())}
            with self.subTest(edition=edition.key):
                self.assertEqual(set(catalog) - set(doc), BEYOND)
                self.assertEqual(set(doc) - set(catalog), set())
                for section, row in doc.items():
                    rule = catalog[section]
                    self.assertEqual(rule.level, row["level"], section)
                    if row["kind"] == "Manual":
                        self.assertTrue(rule.manual, section)
                    else:
                        self.assertEqual(rule.manual, section in R.MANUAL_REVIEW, section)

    def test_manual_review_is_the_documented_deviation(self):
        doc = document(R.EDITIONS[0])
        for section in R.MANUAL_REVIEW:
            self.assertIn(section, doc)
            self.assertEqual(doc[section]["kind"], "Automated", section)


if __name__ == "__main__":
    unittest.main()
