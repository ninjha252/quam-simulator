"""Fast test for the standard-feeder loader (skips green without pandapower)."""
import pytest

pytest.importorskip("pandapower")


def test_selftest_scale_feeders():
    from quam.analysis import _selftest_scale_feeders
    assert _selftest_scale_feeders.run() is True
