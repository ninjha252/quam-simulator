"""W1: literature comparison code (RMP Eq. 20, Peng 2007 decoy gain). Pure Python."""
from __future__ import annotations

from quam.validation import qkd_literature as lit
from quam.validation import qkd_reference as ref


def test_rmp_eq20_equals_printed_nodecoy_variant():
    for L in (5.0, 20.0, 35.0):
        for mu in (0.02, 0.05, 0.3):
            a = lit.rmp_eq20_rate_per_pulse(L, mu, ref.GYS, 1.0)
            b = ref.rate_nodecoy_variant(L, mu, ref.GYS, f=1.0, q=1.0)
            assert abs(a - b) < 1e-15


def test_rmp_eq20_gap_stays_unexplained():
    fn = lambda L, mu, p: lit.rmp_eq20_rate_per_pulse(L, mu, p, 1.0)   # noqa: E731
    d = ref.max_distance(fn, ref.GYS, l_max=300.0, step_km=1.0, tol_km=1e-3)
    assert 40.0 < d < 47.0              # not within 3 km of the published "about 30 km"


def test_peng_decoy_gain_uses_reported_inputs_only():
    runs = lit.peng_predictions()["runs"]
    assert len(runs) == 2
    for r in runs:
        assert abs(r["decoy_gain_ratio"] - 1.0) < 0.02
        assert abs(r["attenuation_db_from_signal"] - r["attenuation_db_printed"]) < 0.05


def test_no_rosenberg_prediction():
    assert not hasattr(lit, "rosenberg_predictions")
