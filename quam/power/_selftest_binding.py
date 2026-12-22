"""Self-test for the T0b DC-estimator-in-the-loop thermal security binding
(with the F-B1 net-injection re-dispatch fix).

Proves the estimator→control coupling is real, honest, inert when healthy, and —
critically — gives GRADED CONVERGENT relief (not divergence-to-zero) for a genuine
overload. Skips green if pandapower is absent (analytic fallback has no estimator).

  * AT-2  Healthy solver ⇒ the DC estimate tracks truth: residual J ≈ 0, no bad-data
          (measurement z = H·θ from the solved angles).
  * AT-3  Healthy solver ⇒ NO binding action: ``binding_curtail_kwh == 0`` ⇒ served
          byte-identical to the un-bound solve. "Only a genuine violation curtails."
  * AT-L1 GRADED CONVERGENT RELIEF (no FDI): as a genuine overload's severity rises,
          curtailment increases MONOTONICALLY and served stays > 0 (never saturates
          to zero) — the anti-divergence property the design requires.
  * AT-L3 STOP-GUARD: a large FDI-fabricated (unrelievable) overload bounds
          curtailment to a finite step with served > 0 — no blackout.
  * AT-6  Positive control: a stealthy FDI ``a = H c`` fires the binding while χ² is
          unchanged (J ≤ threshold) ⇒ invisible to bad-data detection.

Stealth note: the stealth is w.r.t. the χ² **residual**
(``a = H c ∈ range(H)`` ⇒ r unchanged), NOT w.r.t. the flows. Because the slack/
reference is grounded (θ_ref ≡ 0, excluded from the state), ``H_line`` has full column
rank ⇒ its null space is {0} ⇒ **every nonzero c perturbs the estimated line flows**
(there is no "invisible/uniform" gauge direction). A ramp c is used below only to
spread the induced bias across lines, NOT because a uniform c is invisible.

Run:  python3 -m quam.power._selftest_binding
"""

from __future__ import annotations


def main() -> int:
    try:
        import numpy as np
        import pandapower  # noqa: F401
    except Exception:
        print("BINDING SELFTEST SKIPPED (numpy/pandapower absent — analytic fallback has no estimator)")
        return 0

    from quam.core import ScenarioConfig, WorldState, SimClock
    from quam.core.rng import derive_rng
    from quam.core.loop_keys import MEASUREMENT_FDI, ESTIMATOR_STATS
    from quam.power.solver import SolverPowerProvider

    def make():
        sc = ScenarioConfig.from_dict({
            "name": "binding_selftest", "seed": 7, "horizon_s": 30.0, "step_s": 1.0,
            "feeder": "cigre_mv", "n_microgrids": 3, "coordination": "centralized",
            "params": {"power_backend": "solver"},
        })
        p = SolverPowerProvider()
        p.setup(sc, derive_rng(sc.seed, "power"))
        return p

    prov = make()
    if prov.backend != "pandapower" or prov.estimator is None:
        print(f"BINDING SELFTEST SKIPPED (backend={prov.backend}, estimator={prov.estimator is not None})")
        return 0

    def run_tick(p, t, fdi=None):
        w = WorldState(clock=SimClock(t_s=float(t), step_s=1.0))
        if fdi is not None:
            w.extra[MEASUREMENT_FDI] = fdi
        p.step(w)
        es = dict(w.extra.get(ESTIMATOR_STATS, {}))
        es["_served_sum"] = sum(w.grid.served_kw.values())
        return es

    # --- AT-2 + AT-3: healthy ⇒ estimate tracks truth, no binding action ---
    es = {}
    for t in range(4):
        es = run_tick(prov, t)
    assert es["se_max_residual_J"] <= es["se_chi2_threshold"], f"AT-2: J too high: {es}"
    assert es["se_n_bad_data_detected"] == 0, f"AT-2: healthy flagged bad data: {es}"
    assert es["binding_curtail_kwh"] == 0.0, f"AT-3: healthy binding curtailed: {es['binding_curtail_kwh']}"
    print(f"[AT-2/3] healthy: J_max={es['se_max_residual_J']} (thr {es['se_chi2_threshold']}), "
          f"bad_data={es['se_n_bad_data_detected']}, binding_curtail_kwh={es['binding_curtail_kwh']:.3f} OK")

    # --- AT-L1: graded convergent relief on a GENUINE overload (no FDI) ---
    # Force a real relievable overload by shrinking ONE monitored (head) line's limit;
    # increasing severity ⇒ monotone curtailment, served stays > 0 (no divergence).
    def head_line(p):
        return next(k for k, is_ln in enumerate(p._branch_is_line) if is_ln)
    curls, prev = [], -1.0
    for lim in (0.30, 0.25, 0.20, 0.15):
        p = make()
        p._line_limits_mw[head_line(p)] = lim
        r = run_tick(p, 1)
        curls.append((lim, r["binding_curtail_kwh"], r["_served_sum"]))
        assert r["binding_curtail_kwh"] >= prev - 1e-12, f"AT-L1: curtail not monotone at limit {lim}: {curls}"
        assert r["_served_sum"] > 0.1, f"AT-L1: served saturated to ~0 at limit {lim} (divergence!)"
        prev = r["binding_curtail_kwh"]
    assert curls[-1][1] > curls[0][1] > 0.0, f"AT-L1: relief not graded: {curls}"
    print(f"[AT-L1] graded convergent relief (limit→curtail kWh, served kW): "
          f"{[(l, round(c,4), round(s,1)) for l,c,s in curls]} OK")

    # --- AT-L3: stop-guard bounds a large UNrelievable fabricated overload ---
    p = make()
    p._line_limits_mw[head_line(p)] = 0.25
    big = np.arange(1, 15, dtype=float) * 0.05
    r = run_tick(p, 1, fdi=p.estimator.construct_stealthy_fdi(big))
    assert r["_served_sum"] > 0.1, f"AT-L3: big FDI drove served to ~0 (no stop-guard): {r['_served_sum']}"
    assert r["se_max_residual_J"] <= r["se_chi2_threshold"], "AT-L3: fabricate FDI not stealthy"
    print(f"[AT-L3] stop-guard: big fabricate a=Hc ⇒ curtail bounded={r['binding_curtail_kwh']:.3f} kWh, "
          f"served={r['_served_sum']:.1f} kW (>0, no blackout), J≤χ²thr OK")

    # --- AT-6: stealthy a=Hc fires the binding, χ² blind (corrected rationale) ---
    prov = make()
    for t in range(3):
        es = run_tick(prov, t)
    before = es["binding_curtail_kwh"]
    c = np.arange(1, prov.estimator.n_state + 1, dtype=float) * 0.05     # ramp (spreads bias)
    es2 = run_tick(prov, 3, fdi=prov.estimator.construct_stealthy_fdi(c))
    dcurtail = es2["binding_curtail_kwh"] - before
    assert dcurtail > 0.0, f"AT-6: stealthy FDI did not trigger binding (Δ={dcurtail})"
    assert es2["se_max_residual_J"] <= es2["se_chi2_threshold"], "AT-6: a=Hc not stealthy (J rose)"
    print(f"[AT-6] stealthy a=Hc: Δbinding_curtail_kwh=+{dcurtail:.3f} (FIRED); "
          f"J={es2['se_max_residual_J']} ≤ χ²thr {es2['se_chi2_threshold']} (χ²-blind) OK")

    print("BINDING SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
