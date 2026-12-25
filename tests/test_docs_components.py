"""Keep docs/attacks-and-defenses.rst in step with the built-in component catalog."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "attacks-and-defenses.rst"

_DUMP = """
import json, quam
print(json.dumps({
    "Attacks": {n: quam.describe_attack(n)["summary"] for n in quam.list_attacks()},
    "Defenses": {n: quam.describe_defense(n)["summary"] for n in quam.list_defenses()},
}))
"""


@pytest.fixture(scope="module")
def registry():
    # A fresh process, because other tests may register extra components in this one.
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    run = subprocess.run([sys.executable, "-c", _DUMP], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def _rows():
    """(section, subsection, name) for every table row whose first cell is a literal."""
    lines = PAGE.read_text().splitlines()
    section = subsection = ""
    rows = []
    for title, line in zip([""] + lines, lines):
        if line.startswith("---"):
            section, subsection = title, ""
        elif line.startswith("~~~"):
            subsection = title
        match = re.match(r"\s*\* - ``(\w+)``\s*$", line)
        if match:
            rows.append((section, subsection, match.group(1)))
    return rows


@pytest.mark.parametrize("kind", ["Attacks", "Defenses"])
def test_page_lists_exactly_the_registry(kind, registry):
    listed = [name for section, _, name in _rows() if section == kind]
    assert sorted(listed) == sorted(registry[kind])


def test_no_name_is_listed_twice():
    names = [name for _, _, name in _rows()]
    assert len(names) == len(set(names))


def test_deprecated_names_are_in_their_own_subsection(registry):
    listed = {name for _, subsection, name in _rows() if subsection == "Deprecated names"}
    marked = {name for part in registry.values()
              for name, summary in part.items() if summary.startswith("DEPRECATED")}
    assert listed == marked
