"""Self-test for the pure QCSN math (``qcsn_math.py``).

Standalone but needs a real ``WLSStateEstimator`` (built the same way T4/QSTT
do) since every bias is a genuine per-feeder computed number, not synthetic.
Proves:

  1. ``dphi_from_dt`` is the EXACT inverse of the attacker's ``dt = dphi /
     (2*pi*f)`` map (``gps_spoof.py`` lines ~143/152) — round-trips.
  2. ``aggregate_bias`` sums per-bus ``construct_local_clock_bias`` exactly
     (linearity — verified by direct comparison against manual summation).
  3. ``residual_after_coverage`` EXACTLY cancels a covered bus's contribution
     (the subtractive-gate correctness property design needs) and
     leaves an uncovered bus's contribution untouched (§6 Test 4b).
  4. The N=1-covered case is IDENTICAL to zeroing the vector entirely (the
     regression guard that QCSN generalizes single-link QSTT's whole-vector
     pop — the pure-math half of that check).
  5. Determinism: identical inputs -> bit-identical outputs.

Run:  python3 -m quam.quantum.primitives._selftest_qcsn_math
"""
from __future__ import annotations

import math

from .qcsn_math import aggregate_bias, dphi_from_dt, residual_after_coverage


def _build_test_estimator():
    from quam.power.feeders import build_feeder
    from quam.power.estimator import build_feeder_estimator

    net, feeder = build_feeder("cigre_mv")
    est, _limits, _is_line, _order, _sn = build_feeder_estimator(net, feeder.pcc_bus)
    assert est is not None and len(est.adjacency_idx) >= 3, "cigre_mv must yield >=3 lines"
    return est


def _check_dphi_from_dt_exact_inverse() -> None:
    for dt_us in (0.0, 0.5, -1.2, 12.0):
        dt_s = dt_us * 1e-6
        dphi = dphi_from_dt(dt_s, f_hz=60.0)
        # Exact inverse of gps_spoof.py's own dt = dphi / (2*pi*f).
        back_dt_s = dphi / (2.0 * math.pi * 60.0)
        assert abs(back_dt_s - dt_s) < 1e-18, f"round-trip failed: {dt_s} -> {dphi} -> {back_dt_s}"
    print("[1] dphi_from_dt is the EXACT inverse of gps_spoof.py's dt=dphi/(2*pi*f) map (round-trip) OK")


def _check_aggregate_bias_is_exact_linear_sum() -> None:
    est = _build_test_estimator()
    buses = [0, 1, 2]
    bus_dphi = {b: 0.0003 * (i + 1) for i, b in enumerate(buses)}

    got = aggregate_bias(est, bus_dphi)
    manual = sum((est.construct_local_clock_bias(b, dphi) for b, dphi in bus_dphi.items()),
                 start=est.construct_local_clock_bias(buses[0], 0.0) * 0.0)
    import numpy as np
    assert np.allclose(got, manual, atol=1e-15), "aggregate_bias diverges from manual per-bus summation"
    assert float(np.linalg.norm(got)) > 0.0, "expected a nonzero aggregate bias"
    print(f"[2] aggregate_bias == exact manual per-bus sum (linearity, {len(buses)} buses) OK")


def _check_subtractive_gate_exact_cancellation() -> None:
    est = _build_test_estimator()
    buses = [0, 1, 2]
    dt_s_per_bus = {0: 3.0e-7, 1: -5.0e-7, 2: 8.0e-7}
    bus_dphi = {b: dphi_from_dt(dt) for b, dt in dt_s_per_bus.items()}
    combined = aggregate_bias(est, bus_dphi)
    bus_dt_channel = {f"bus{b}": dt for b, dt in dt_s_per_bus.items()}

    # Full coverage -> every contribution subtracted -> ~zero residual.
    full_corrected, full_report = residual_after_coverage(est, combined, bus_dt_channel, covered=buses)
    import numpy as np
    assert float(np.linalg.norm(full_corrected)) < 1e-9, (
        f"full coverage did not exactly cancel the combined bias: residual norm={np.linalg.norm(full_corrected)}"
    )
    assert all(full_report[b]["detected"] and full_report[b]["corrected"] for b in buses)
    print(f"[3] full coverage EXACTLY cancels the combined bias "
          f"(residual norm={float(np.linalg.norm(full_corrected)):.2e}) OK")

    # Partial coverage (bus 1 only) -> bus 1's contribution removed, buses 0/2's SURVIVE.
    partial_corrected, partial_report = residual_after_coverage(est, combined, bus_dt_channel, covered=[1])
    expected_residual = combined - est.construct_local_clock_bias(1, dphi_from_dt(dt_s_per_bus[1]))
    assert np.allclose(partial_corrected, expected_residual, atol=1e-15), (
        "partial coverage residual does not match combined-minus-bus1 exactly"
    )
    assert float(np.linalg.norm(partial_corrected)) > 1e-6, "expected a real, nonzero residual under partial coverage"
    assert 1 in partial_report and partial_report[1]["corrected"]
    print(f"[4] partial coverage (bus 1 only) subtracts EXACTLY bus 1's contribution, "
          f"leaving buses {{0,2}}'s bias untouched (residual norm="
          f"{float(np.linalg.norm(partial_corrected)):.4f}) OK")


def _check_n1_covered_matches_whole_vector_pop() -> None:
    """The N=1 special case must be identical to today's QSTTProvider whole-
    vector pop -- a single covered bus's subtraction, when
    that bus is the ONLY contributor, leaves an all-zero vector, exactly as
    popping the (single-contributor) MEASUREMENT_FDI slot would."""
    est = _build_test_estimator()
    dt_s = 6.0e-7
    a = est.construct_local_clock_bias(1, dphi_from_dt(dt_s))
    corrected, report = residual_after_coverage(est, a, {"bus1": dt_s}, covered=[1])
    import numpy as np
    assert float(np.linalg.norm(corrected)) < 1e-12, (
        f"N=1 covered case should exactly zero a single-contributor vector (== today's pop), "
        f"got residual norm={np.linalg.norm(corrected)}"
    )
    print("[5] N=1 covered (single contributor) == today's QSTTProvider whole-vector pop "
          "(exact zero residual) OK")


def _check_determinism() -> None:
    est = _build_test_estimator()
    buses = [0, 2, 4]
    dt_s_per_bus = {0: 1.0e-7, 2: -2.0e-7, 4: 3.0e-7}
    bus_dphi = {b: dphi_from_dt(dt) for b, dt in dt_s_per_bus.items()}
    bus_dt_channel = {f"bus{b}": dt for b, dt in dt_s_per_bus.items()}

    a1 = aggregate_bias(est, bus_dphi)
    a2 = aggregate_bias(est, bus_dphi)
    import numpy as np
    assert np.array_equal(a1, a2), "aggregate_bias not deterministic"

    c1, _ = residual_after_coverage(est, a1, bus_dt_channel, covered=[0, 2])
    c2, _ = residual_after_coverage(est, a1, bus_dt_channel, covered=[0, 2])
    assert np.array_equal(c1, c2), "residual_after_coverage not deterministic"
    print("[6] determinism: identical inputs -> bit-identical aggregate_bias/residual_after_coverage OK")


def main() -> int:
    try:
        import numpy  # noqa: F401
        import pandapower  # noqa: F401
    except Exception:
        print("QCSN MATH SELFTEST SKIPPED (numpy/pandapower absent)")
        return 0

    _check_dphi_from_dt_exact_inverse()
    _check_aggregate_bias_is_exact_linear_sum()
    _check_subtractive_gate_exact_cancellation()
    _check_n1_covered_matches_whole_vector_pop()
    _check_determinism()

    print("QCSN MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
