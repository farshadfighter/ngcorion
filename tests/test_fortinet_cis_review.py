"""Offline FortiGate catalogue check against both CIS benchmark documents.

Locks every control's Automated/Manual designation and CIS level to the JSON
extract of the document for its own edition, so a hand edit to rules.py cannot
silently drift from the benchmark.
"""

import json
from pathlib import Path
import unittest

from app.modules.fortinet.audit.rules import (
    EDITIONS,
    controls_for_edition,
    get_fortinet_controls,
    parse_release,
    resolve_edition,
)
from app.modules.fortinet.audit.cis_map import (
    CIS_BENCHMARK_SECTIONS,
    CIS_BENCHMARK_SECTIONS_74,
)

ROOT = Path(__file__).resolve().parents[1]
DOCS = {
    "7.0": ROOT / ".cis-extract/CIS_Fortigate_7.0.x_Benchmark_v1.4.1.json",
    "7.4": ROOT / ".cis-extract/CIS_FortiGate_7.4.x_Benchmark_v1.0.1.json",
}
# Disabled at the client's request; 0.1 is the module's own beyond-benchmark check.
DISABLED = {"3.1", "3.3"}
BEYOND = {"0.1"}


def document(edition):
    return {row["section"]: row for row in json.loads(DOCS[edition.key].read_text())}


class TestFortiGateCISReview(unittest.TestCase):
    def test_every_edition_matches_its_document(self):
        base = get_fortinet_controls()
        for edition in EDITIONS:
            doc = document(edition)
            cat = {c.cis_id: c for c in controls_for_edition(base, edition)}
            with self.subTest(edition=edition.key):
                self.assertEqual(set(doc) - set(cat), DISABLED)
                self.assertEqual(set(cat) - set(doc), BEYOND)
                for section in set(doc) & set(cat):
                    control = cat[section]
                    self.assertEqual(control.cis_type, doc[section]["kind"], section)
                    self.assertEqual(control.level, doc[section]["level"], section)
                    self.assertIn(control.level, {"L1", "L2"}, section)
                    self.assertIn(control.cis_type, {"Automated", "Manual"}, section)

    def test_maps_agree_with_the_documents(self):
        for edition, rows in zip(EDITIONS, (CIS_BENCHMARK_SECTIONS, CIS_BENCHMARK_SECTIONS_74)):
            doc = document(edition)
            with self.subTest(edition=edition.key):
                self.assertEqual({r["section"] for r in rows}, set(doc) - DISABLED)
                for row in rows:
                    self.assertEqual(row["type"], doc[row["section"]]["kind"], row["section"])

    def test_release_boundary_picks_the_newer_edition(self):
        self.assertEqual(resolve_edition(parse_release("7.3.9")).key, "7.0")
        self.assertEqual(resolve_edition(parse_release("7.4.0")).key, "7.4")
        self.assertEqual(resolve_edition(parse_release("7.4")).key, "7.4")


if __name__ == "__main__":
    unittest.main()
