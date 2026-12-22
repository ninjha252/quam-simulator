"""Run every committed self-test as a pytest case.

Discovery is by convention (``_selftest*.py`` modules exposing ``main() -> int``),
so a self-test added for a new stage is picked up without touching this file.
"""
from __future__ import annotations

import importlib
import pathlib
import pkgutil
from typing import List

import pytest

import quam

_ROOT = pathlib.Path(quam.__file__).parent


def _discover() -> List[str]:
    names: List[str] = []
    for path in sorted(_ROOT.rglob("_selftest*.py")):
        if "sequence_worker" in path.parts:
            continue
        rel = path.relative_to(_ROOT).with_suffix("")
        names.append("quam." + ".".join(rel.parts))
    return names


SELFTESTS = _discover()


@pytest.mark.slow
@pytest.mark.parametrize("module_name", SELFTESTS, ids=lambda n: n.rsplit(".", 1)[-1])
def test_selftest_passes(module_name: str, capsys: pytest.CaptureFixture) -> None:
    module = importlib.import_module(module_name)
    main = getattr(module, "main", None)
    if main is None:
        pytest.skip(f"{module_name} has no main() entry point")
    rc = main()
    if rc != 0:
        pytest.fail(f"{module_name}.main() returned {rc}\n{capsys.readouterr().out[-4000:]}")


def test_selftests_were_discovered() -> None:
    assert len(SELFTESTS) > 30, f"expected the full self-test suite, found {len(SELFTESTS)}"
