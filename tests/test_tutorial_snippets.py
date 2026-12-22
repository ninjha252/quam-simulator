"""Run every tutorial snippet in a fresh process and compare stdout with its stored .out file."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SNIPPETS = ROOT / "docs" / "tutorials" / "snippets"
sys.path.insert(0, str(SNIPPETS))
import _requires  # noqa: E402

FILES = sorted(SNIPPETS.glob("ch[0-9][0-9]_step*.py"))


@pytest.fixture(scope="session")
def mpl_dir(tmp_path_factory):
    # One matplotlib cache for the whole file, so the font cache is built only once.
    return tmp_path_factory.mktemp("mplconfig")


def test_every_snippet_has_an_output_file():
    # A snippet whose optional dependency is absent here cannot have been regenerated here.
    lacking = [p.name for p in FILES
               if not p.with_suffix(".out").exists() and not _requires.missing(p)]
    assert not lacking, f"missing .out for: {lacking}"


@pytest.mark.parametrize("path", FILES, ids=[p.stem for p in FILES])
def test_snippet_output_matches(path, mpl_dir):
    absent = _requires.missing(path)
    if absent:
        pytest.skip(f"missing optional dependency: {', '.join(absent)}")
    env = dict(os.environ)
    env.pop("QUAM_QKD_HARDWARE", None)
    env.update(PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    env.setdefault("MPLCONFIGDIR", str(mpl_dir))
    run = subprocess.run([sys.executable, str(path)], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    assert run.stdout == path.with_suffix(".out").read_text()
