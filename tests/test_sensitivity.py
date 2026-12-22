"""Fast tests for the sensitivity harness."""
from pathlib import Path

import quam


def test_imports_from_this_tree():
    root = Path(__file__).resolve().parents[1]
    assert Path(quam.__file__).resolve().is_relative_to(root)


def test_selftest():
    from quam.analysis import _selftest_sensitivity
    _selftest_sensitivity.run()


def test_inert_is_not_holds():
    from quam.analysis import sensitivity as sv
    pts = [{"arm_means": {"a": {"nadir_hz": 58.0}}} for _ in range(5)]
    moved, _ = sv._sentinel_moved(pts, ("nadir_hz",))
    assert moved is False
