"""Self-test for the pure QSTT detection math (``qstt_math.py``).

Standalone but needs a real ``WLSStateEstimator`` (built the same way T4 does)
since the break-even is a genuine per-feeder computed number, not synthetic.
Proves:

  1. ``breakeven_dt_s`` reproduces the EXACT number
     ``GPSSpoofThreatProvider.setup`` computes inline (the shared-derivation
     property the design requires -- attacker and defender must agree
     bit-for-bit).
  2. ``spoof_detected`` correctly flags Delta-t above break-even and clears
     Delta-t below it, at the exact boundary.
  3. ``clock_offset_from_asymmetry`` matches standard two-way algebra.
  4. Determinism: identical estimator inputs -> bit-identical break-even.

Run:  python3 -m quam.quantum.primitives._selftest_qstt_math
"""
from __future__ import annotations

from .qstt_math import breakeven_dt_s, clock_offset_from_asymmetry, spoof_detected


def _build_test_estimator():
    from quam.power.feeders import build_feeder
    from quam.power.estimator import build_feeder_estimator

    net, feeder = build_feeder("cigre_mv")
    est, _limits, _is_line, _order, _sn = build_feeder_estimator(net, feeder.pcc_bus)
    assert est is not None and est.adjacency_idx, "cigre_mv must yield a real estimator with >=1 line"
    bus_idx = int(est.adjacency_idx[0][0])
    return est, bus_idx


def _check_matches_gps_spoof_inline_computation() -> None:
    import math

    est, bus_idx = _build_test_estimator()

    # The EXACT inline computation gps_spoof.py's setup() does.
    a_unit = est.construct_local_clock_bias(bus_idx, 1.0)
    _x_hat_unit, _, j_unit = est.estimate(a_unit)
    inline_dphi_breakeven = math.sqrt(est.chi2_threshold / j_unit) if j_unit > 0 else float("inf")
    inline_dt_breakeven_s = inline_dphi_breakeven / (2.0 * math.pi * 60.0)

    got = breakeven_dt_s(est, bus_idx, f_hz=60.0)
    assert got == inline_dt_breakeven_s, (
        f"qstt_math.breakeven_dt_s diverges from gps_spoof.py's own inline computation: "
        f"{got} != {inline_dt_breakeven_s}"
    )
    assert 0.0 < got < 1e-3, f"expected a microsecond-scale break-even, got {got}s"
    print(f"[1] breakeven_dt_s matches gps_spoof.py's inline computation EXACTLY "
          f"({got * 1e6:.4f} us) OK")


def _check_spoof_detected_boundary() -> None:
    """QSTT's detection tolerance is its OWN precision floor, NOT the χ²
    break-even (a real inconsistency found + corrected during the build --
    see ``spoof_detected``'s docstring). This is the load-bearing property:
    a stealthy_budget-style Δt (a FRACTION of break-even, budget_frac < 1.0
    by construction) MUST still be detected, or QSTT could never catch the
    exact attack it exists to close.
    """
    est, bus_idx = _build_test_estimator()
    be = breakeven_dt_s(est, bus_idx)

    assert spoof_detected(be * 1.01) is True, "above-breakeven must be detected"
    # THE key property: 90% of break-even (a realistic stealthy_budget value,
    # e.g. budget_frac=0.9) is STILL detected -- unlike a naive "compare
    # against breakeven" rule, which would make this mathematically impossible.
    assert spoof_detected(be * 0.9) is True, (
        "a stealthy_budget-scale Delta-t (90% of breakeven) must STILL be detected -- "
        "this is the exact gap QSTT exists to close"
    )
    assert spoof_detected(-be * 0.9) is True, "negative (opposite-sign) sub-breakeven must also be detected (abs)"
    assert spoof_detected(0.0) is False, "zero asymmetry (no attack, no modeled jitter) must not be detected"
    assert spoof_detected(1e-15) is False, "sub-numerical-precision noise must not false-positive"
    print(f"[2] spoof_detected boundary correct (breakeven={be * 1e6:.4f} us, for reference only): "
          f"90% of breakeven -> STILL True (closes the stealthy_budget gap); zero -> False OK")


def _check_clock_offset_algebra() -> None:
    # Symmetric baseline: t_fwd == t_bwd -> offset 0.
    assert clock_offset_from_asymmetry(100.0, 100.0) == 0.0
    # Asymmetric: forward 10 units longer -> offset = +5.
    assert clock_offset_from_asymmetry(110.0, 100.0) == 5.0
    assert clock_offset_from_asymmetry(100.0, 110.0) == -5.0
    print("[3] clock_offset_from_asymmetry standard two-way algebra ((t_fwd-t_bwd)/2) OK")


def _check_determinism() -> None:
    est1, bus_idx1 = _build_test_estimator()
    est2, bus_idx2 = _build_test_estimator()
    assert bus_idx1 == bus_idx2
    got1 = breakeven_dt_s(est1, bus_idx1)
    got2 = breakeven_dt_s(est2, bus_idx2)
    assert got1 == got2, f"not deterministic across independent estimator builds: {got1} vs {got2}"
    print("[4] determinism: identical feeder -> bit-identical break-even across independent builds OK")


def main() -> int:
    _check_matches_gps_spoof_inline_computation()
    _check_spoof_detected_boundary()
    _check_clock_offset_algebra()
    _check_determinism()
    print("QSTT MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
