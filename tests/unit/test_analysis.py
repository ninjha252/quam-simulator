"""Focused behavioral checks for analysis."""
import math
import pytest
from quam.analysis import aggregate, run_batch, sweep
BASE = {'horizon_s': 2, 'n_microgrids': 2, 'params': {'power_backend': 'analytic'}}


def test_empty_rejected():
    with pytest.raises(ValueError):
        aggregate([])


def test_mean():
    assert aggregate([1, 2, 3]).mean == 2


def test_sample_std():
    assert aggregate([1, 2, 3]).std == 1


def test_sem():
    assert aggregate([1, 2, 3]).sem == pytest.approx(1/math.sqrt(3))


def test_constant_interval():
    s = aggregate([4, 4, 4])
    assert s.ci_low == s.ci_high == 4


def test_singleton_uncertainty():
    s = aggregate([4])
    assert s.n == 1 and math.isnan(s.ci_halfwidth)


def test_confidence_widens_interval():
    assert aggregate([1,2,3], .99).ci_halfwidth > aggregate([1,2,3], .9).ci_halfwidth


def test_interval_symmetry():
    s = aggregate([1,2,4])
    assert s.mean-s.ci_low == pytest.approx(s.ci_high-s.mean)


def test_extrema():
    s = aggregate([-2, 4, 1])
    assert (s.min, s.max, s.n) == (-2, 4, 3)


def test_batch_seeds_deduplicated():
    b = run_batch(BASE, [2, 1, 2], metrics=["served_kwh"])
    assert b.seeds == [2, 1] and b.n == 2 and len(b.raw["served_kwh"]) == 2


def test_batch_no_seeds():
    with pytest.raises(ValueError):
        run_batch(BASE, [])


def test_sweep_values():
    s = sweep(BASE, "horizon_s", [1,2], [1], metrics=["n_ticks"])
    assert s[1].mean("n_ticks") == 1 and s[2].mean("n_ticks") == 2


def test_batch_inputs_unchanged():
    base = dict(BASE)
    run_batch(base, [9], metrics=["served_kwh"])
    assert base == BASE and "seed" not in base


