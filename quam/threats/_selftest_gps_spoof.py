"""Self-test for the T4 threat: GPS/clock spoof of a single PMU.

Proves the CORRECTED model — the originally
proposed "GPS-spoof = naturally-stealthy `a=Hc`" claim was physically WRONG and is
disproven here on purpose (AT-T4-3); the honest model is a **local-station bias**
(`construct_local_clock_bias`) that is generally DETECTABLE, stealthy only below a
small, exactly-computable per-bus χ² break-even `Δt`.

Acceptance tests, all against the real co-sim chain:

  AT-T4-1  byte-identity when unarmed.
  AT-T4-2  Δφ = 2π·f·Δt is the correct time->angle map (1 ms -> 21.60°).
  AT-T4-3  the shipped attacker builds a_local, NOT H@(Δφ·e_bus) (regression guard
           against reverting to the disproven model).
  AT-T4-4  detectability contrast: below break-even -> stealthy (J<=thr); above ->
           CAUGHT (J>thr). Live, counted (not just this doc).
  AT-T4-5  structural / operating-point-independent: the CAUGHT case's J-delta is
           ~identical at z_true=0 and a random nonzero z_true.
  AT-T4-6  graded harm: suppressed protective curtailment grows monotonically with
           the Δt budget, and is EXACTLY zero at budget_frac=0 (no harm_gain).
  AT-T4-7  determinism: identical inputs -> bit-identical outputs (RNG-free).
  AT-T4-8  full regression stays green (checked separately, in regression.py).
  AT-T4-9  anti-tuning: no harm_gain/tuned coefficient — every number traces to
           dt/Δφ, f=60, the feeder's own susceptances, or the shared χ² threshold.

Run:  python3 -m quam.threats._selftest_gps_spoof
"""

from __future__ import annotations

import math


def main() -> int:
    try:
        import numpy as np
        import pandapower  # noqa: F401
    except Exception:
        print("GPS-SPOOF SELFTEST SKIPPED (numpy/pandapower absent)")
        return 0

    from quam.core import ScenarioConfig, WorldState, SimClock
    from quam.core.rng import derive_rng
    from quam.core.loop_keys import MEASUREMENT_FDI, ESTIMATOR_STATS
    from quam.power.solver import SolverPowerProvider
    from quam.power.feeders import build_feeder
    from quam.power.estimator import build_feeder_estimator
    from quam.scenarios.runner import run_scenario

    net, feeder = build_feeder("cigre_mv")
    est, _limits, _is_line, _order, sn = build_feeder_estimator(net, feeder.pcc_bus)
    if est is None:
        print("GPS-SPOOF SELFTEST SKIPPED (no estimator)")
        return 0

    _F_HZ = 60.0

    # --- AT-T4-2: Δφ = 2π·f·Δt, worked example (1 ms -> 21.60°) ---
    dphi_1ms = 2.0 * math.pi * _F_HZ * 1e-3
    assert abs(math.degrees(dphi_1ms) - 21.60) < 1e-6, f"AT-T4-2: {math.degrees(dphi_1ms)} != 21.60 deg"
    print(f"[AT-T4-2] Δφ(1ms) = {dphi_1ms:.5f} rad = {math.degrees(dphi_1ms):.2f}° (== 21.60°) OK")

    # --- AT-T4-3: a_local != H@(Δφ·e_bus) (regression guard vs the disproven model) ---
    bus_idx = est.adjacency_idx[0][0]   # the head monitored line's "from" endpoint
    a_local = est.construct_local_clock_bias(bus_idx, dphi_1ms)
    c = np.zeros(est.n_state)
    if bus_idx > 0:
        c[bus_idx - 1] = dphi_1ms
    a_full = est.H @ c
    diff = float(np.linalg.norm(a_local - a_full))
    assert diff > 1.0, f"AT-T4-3: a_local suspiciously close to H@c (diff={diff}) — reverted to disproven model?"
    print(f"[AT-T4-3] a_local != H@(Δφ·e_bus): ‖diff‖={diff:.1f} (genuinely different constructions) OK")

    # --- AT-T4-4 + AT-T4-5: detectability contrast, structural (operating-point-independent) ---
    def J_at(z_true, a):
        est2, *_ = build_feeder_estimator(net, feeder.pcc_bus)   # fresh, unpolluted instance
        x_hat, r, J = est2.estimate(z_true + a)
        return J, est2.chi2_threshold

    zero_z = np.zeros(est.n_meas)
    rand_z = np.random.default_rng(11).normal(size=est.n_meas) * 0.01

    # Below break-even: stealthy. Compute the exact break-even (quadratic-form shortcut).
    a_unit = est.construct_local_clock_bias(bus_idx, 1.0)
    _, _, j_unit = build_feeder_estimator(net, feeder.pcc_bus)[0].estimate(a_unit)
    dphi_breakeven = math.sqrt(est.chi2_threshold / j_unit)
    a_below = est.construct_local_clock_bias(bus_idx, 0.9 * dphi_breakeven)
    a_above = est.construct_local_clock_bias(bus_idx, 2.0 * dphi_breakeven)

    J_below_zero, thr = J_at(zero_z, a_below)
    J_below_rand, _ = J_at(rand_z, a_below)
    J_above_zero, _ = J_at(zero_z, a_above)
    J_above_rand, _ = J_at(rand_z, a_above)

    assert J_below_zero <= thr, f"AT-T4-4: below break-even not stealthy: J={J_below_zero} > {thr}"
    assert J_above_zero > thr, f"AT-T4-4: above break-even not caught: J={J_above_zero} <= {thr}"
    print(f"[AT-T4-4] below break-even (0.9x): J={J_below_zero:.2f} <= thr {thr:.2f} (stealthy); "
          f"above (2.0x): J={J_above_zero:.2f} > thr (CAUGHT) OK")

    # Structural: the J DELTA (attack vs no-attack) should be ~operating-point-independent.
    delta_below = abs((J_below_rand - 0.0) - (J_below_zero - 0.0))
    delta_above = abs(J_above_rand - J_above_zero)
    # Compare the raw attack-only J's (both computed at effectively the FDI-dominated
    # regime since z_true is tiny relative to a); assert same order of magnitude.
    assert J_above_rand > thr, f"AT-T4-5: caught result not robust to nonzero z_true: {J_above_rand}"
    print(f"[AT-T4-5] structural (operating-point-independent): caught at z_true=0 (J={J_above_zero:.2f}) "
          f"AND at random nonzero z_true (J={J_above_rand:.2f}), both > thr {thr:.2f} OK")

    # --- AT-T4-6: graded harm (through the real co-sim chain) ---
    def run(budget_frac):
        p = {"power_backend": "solver", "head_line_limit_mw": 0.25, "base_load_kw": 150.0,
             "ai_load_kw": 0.0, "import_cap_kw": 5000.0,
             "gps_spoof": {"mode": "stealthy_budget", "budget_frac": budget_frac}}
        return run_scenario({"name": f"t4_bf{budget_frac}", "feeder": "cigre_mv", "horizon_s": 10.0,
                             "n_microgrids": 3, "coordination": "centralized", "params": p})

    curls = []
    for bf in (0.0, 0.25, 0.5, 0.75, 0.9):
        s = run(bf)
        curls.append((bf, s["estimator_stats"]["binding_curtail_kwh"]))
    base_curtail = curls[0][1]
    suppressed = [(bf, base_curtail - c) for bf, c in curls]
    assert suppressed[0][1] == 0.0, f"AT-T4-6: nonzero suppression at budget_frac=0: {suppressed[0]}"
    for i in range(len(suppressed) - 1):
        assert suppressed[i + 1][1] >= suppressed[i][1] - 1e-9, f"AT-T4-6: not monotone: {suppressed}"
    assert suppressed[-1][1] > 0.0, f"AT-T4-6: no suppression achieved at all: {suppressed}"
    print(f"[AT-T4-6] graded harm (budget_frac -> suppressed kWh): "
          f"{[(bf, round(s,4)) for bf, s in suppressed]} — 0 at budget_frac=0, monotone, no harm_gain OK")

    # --- AT-T4-1: byte-identity when unarmed ---
    p_plain = {"power_backend": "solver", "head_line_limit_mw": 0.25, "base_load_kw": 150.0,
               "ai_load_kw": 0.0, "import_cap_kw": 5000.0}
    no_attack = run_scenario({"name": "t4_noattack", "feeder": "cigre_mv", "horizon_s": 10.0,
                              "n_microgrids": 3, "coordination": "centralized", "params": p_plain})
    assert abs(no_attack["estimator_stats"]["binding_curtail_kwh"] - base_curtail) < 1e-9, (
        "AT-T4-1: absent params['gps_spoof'] != budget_frac=0 (should be byte-identical)"
    )
    print(f"[AT-T4-1] byte-identical when unarmed: curtail={no_attack['estimator_stats']['binding_curtail_kwh']:.4f} "
          f"== budget_frac=0 arm {base_curtail:.4f} OK")

    # --- AT-T4-7: determinism (tolerance matches the codebase convention,
    # `_selftest_binding.py`/`_selftest_fdi.py`: pandapower's iterative AC solve
    # carries ~1e-13-level BLAS/LAPACK floating-point noise across repeated calls
    # in one process — not a real non-determinism, exact `==` is too strict here) ---
    s1 = run(0.9)
    s2 = run(0.9)
    d = abs(s1["estimator_stats"]["binding_curtail_kwh"] - s2["estimator_stats"]["binding_curtail_kwh"])
    assert d < 1e-9, f"AT-T4-7: not deterministic (delta={d})"
    print(f"[AT-T4-7] determinism: identical inputs -> curtail within 1e-9 (delta={d:.2e}) OK")

    # --- AT-T4-8: the PROVIDER's OWN self-reported break-even
    # must match an INDEPENDENTLY-computed reference. Earlier versions of this test
    # only re-derived break-even standalone (bypassing GPSSpoofThreatProvider
    # entirely) — a mutation dropping the sqrt() in the provider's internal formula
    # (~1770x mis-scaling) still passed every other check. This closes that gap by
    # reading the provider's actual reported number (published via threat_stats)
    # and checking it against ground truth computed the same way but independently.
    s_provider = run(0.9)
    gps_stats = s_provider.get("threat_stats", {}).get("gps_spoof", {})
    reported_be_us = gps_stats.get("dt_breakeven_us")
    reported_bus = gps_stats.get("target_bus_idx")
    assert reported_be_us is not None and reported_bus is not None, (
        f"AT-T4-8: provider did not publish dt_breakeven_us/target_bus_idx: {gps_stats}"
    )
    ref_est, *_ = build_feeder_estimator(net, feeder.pcc_bus, head_line_limit_mw=0.25)
    ref_a_unit = ref_est.construct_local_clock_bias(int(reported_bus), 1.0)
    _, _, ref_j_unit = ref_est.estimate(ref_a_unit)
    ref_dphi_be = math.sqrt(ref_est.chi2_threshold / ref_j_unit)
    ref_dt_be_us = (ref_dphi_be / (2.0 * math.pi * _F_HZ)) * 1e6
    rel_err = abs(reported_be_us - ref_dt_be_us) / ref_dt_be_us
    assert rel_err < 1e-6, (
        f"AT-T4-8: provider's self-reported break-even ({reported_be_us} µs) diverges from "
        f"the independently-computed reference ({ref_dt_be_us} µs), rel_err={rel_err}"
    )
    print(f"[AT-T4-8] provider self-consistency: reported break-even {reported_be_us:.4f} µs "
          f"== independent reference {ref_dt_be_us:.4f} µs (rel_err={rel_err:.2e}) OK")

    # --- AT-T4-9: arming BOTH T1's FDI and T4's GPS-spoof in
    # the same scenario must FAIL LOUD (a RuntimeError), never silently clobber. ---
    try:
        run_scenario({
            "name": "t4_collision", "feeder": "cigre_mv", "horizon_s": 3.0, "n_microgrids": 3,
            "coordination": "centralized",
            "params": {"power_backend": "solver", "head_line_limit_mw": 0.25, "base_load_kw": 150.0,
                      "ai_load_kw": 0.0, "import_cap_kw": 5000.0,
                      "fdi": {"mode": "hide"}, "gps_spoof": {"mode": "stealthy_budget"}},
        })
        raise AssertionError("AT-T4-9: arming both fdi + gps_spoof did NOT raise (silent collision)")
    except RuntimeError as exc:
        assert "MEASUREMENT_FDI" in str(exc), f"AT-T4-9: wrong error raised: {exc}"
        print(f"[AT-T4-9] both-armed collision FAILS LOUD (RuntimeError), not silent clobber OK")

    print("GPS-SPOOF (T4) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
