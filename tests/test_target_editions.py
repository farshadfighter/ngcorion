"""The target picker shows the releases each family's benchmark covers."""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.targets.router import _editions_of


@pytest.mark.parametrize("family,expected", [
    # every release the family's documents score, oldest first
    ("mysql", ["5.6", "5.7", "8.0", "8.4", "9.7"]),
    ("mariadb", ["10.6", "10.11"]),
    ("postgresql", ["15", "16", "17", "18"]),
    ("redis", ["7.0", "7.2", "7.4"]),
    ("oracle", ["11g", "12c", "18c", "19c", "23ai", "26ai"]),
    ("esxi", ["6.7", "7.0", "8.0", "9.0"]),
])
def test_a_versioned_family_lists_its_releases(family, expected):
    assert _editions_of(family) == expected


def test_a_family_without_editions_lists_nothing():
    """Its benchmark covers the family as a whole, so there is no release to name."""
    assert _editions_of("nginx") == []
    assert _editions_of("not-a-family") == []
