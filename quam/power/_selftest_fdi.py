"""Self-test for the T1 threat: stealthy FDI vs the WLS estimator
(hide-a-real-overload). The honest, dial-free FDI-in-EMS result.

Scenario: a **single binding line** (a tight security/
contingency limit on the feeder-head monitored line) + a **genuine, physical**
overload driven by dispatch (heavy import). The attacker, knowing the topology
(H is the same feeder model), injects ``a = H·c`` aligned to the head line to
pull its ESTIMATE below the limit — concealing the violation so the operator's
security re-dispatch stands down.

Proves (skips green if pandapower absent):
  * **Graded harm.** As the genuine overload grows, the **suppressed protective
    curtailment** (the EENS the operator WOULD have shed to relieve the line, but
    does not, because the FDI conceals the violation) grows MONOTONICALLY — the
    harm is denominated in the real overload magnitude, no tuned coefficient.
  * **Real violation persists.** Under the FDI the committed line loading stays
    high (operator fooled) vs. relieved without it — the physical consequence.
  * **Stealth is structural.** ``a = H·c`` leaves the χ² residual unchanged
    (J ≤ threshold) ⇒ invisible to bad-data detection.
  * **Naive contrast.** A non-``Hc`` bias of the SAME norm is CAUGHT (J ≫ thr) —
    the honest stealthy-vs-detectable contrast.

The FDI vector ``c`` sets only the (structural) concealment; the harm magnitude
is the physical overload. There is no ``harm_gain``.

Run:  python3 -m quam.power._selftest_fdi
"""

from __future__ import annotations

_HEAD_LIMIT_MW = 0.25   # the single binding line's security limit


def _true_head_loading(pp) -> float:
    """Committed TRUE loading_percent of the head monitored line (first in-service,
    non-open-switched line) — the physical consequence the operator faces."""
    sw = getattr(pp.net, "switch", None)
    open_l = set()
    if sw is not None and len(sw) > 0:
        open_l = {int(r.element) for _, r in sw.iterrows() if r.et == "l" and not bool(r.closed)}
    for li in pp.net.line.index:
        if bool(pp.net.line.at[li, "in_service"]) and int(li) not in open_l:
            return float(pp.net.res_line.at[li, "loading_percent"])
    return 0.0


def main() -> int:
    try:
        import numpy as np
        import pandapower  # noqa: F401
    except Exception:
        print("FDI SELFTEST SKIPPED (numpy/pandapower absent)")
        return 0

    from quam.core import ScenarioConfig, WorldState, SimClock
    from quam.core.rng import derive_rng
    from quam.core.loop_keys import MEASUREMENT_FDI, ESTIMATOR_STATS
    from quam.power.solver import SolverPowerProvider

    def make(base_load_kw):
        sc = ScenarioConfig.from_dict({"name": "t1", "seed": 7, "horizon_s": 10.0, "step_s": 1.0,
            "feeder": "cigre_mv", "n_microgrids": 3, "coordination": "centralized",
            "params": {"power_backend": "solver", "head_line_limit_mw": _HEAD_LIMIT_MW,
                       "base_load_kw": base_load_kw, "ai_load_kw": 0.0, "import_cap_kw": 5000.0}})
        p = SolverPowerProvider()
        p.setup(sc, derive_rng(sc.seed, "power"))
        return p

    p0 = make(150.0)
    if p0.backend != "pandapower" or p0.estimator is None:
        print(f"FDI SELFTEST SKIPPED (backend={p0.backend})")
        return 0

    def run(p, fdi=None):
        w = WorldState(clock=SimClock(t_s=1.0, step_s=1.0))
        if fdi is not None:
            w.extra[MEASUREMENT_FDI] = fdi
        p.step(w)
        return dict(w.extra.get(ESTIMATOR_STATS, {}))

    def hide_vector(p, head_est_mw, target_mw):
        """a = H c pulling the head-line estimate from head_est_mw down to target_mw."""
        est = p.estimator
        head_row = est.H[est.n_bus]                          # head (first) line-flow row
        delta_pu = (head_est_mw - target_mw) / p._est_sn
        c = -head_row * (delta_pu / float(head_row @ head_row))
        return est.H @ c

    print(f"single binding line (head, limit {_HEAD_LIMIT_MW} MW); sweep genuine overload:")
    suppressed, persists = [], True
    for bl in (150.0, 220.0, 300.0):
        p_no = make(bl); es0 = run(p_no)                     # (a) no FDI: operator relieves
        head_est, curl0, tl0 = es0["head_line_est_mw"], es0["binding_curtail_kwh"], _true_head_loading(p_no)
        p_fdi = make(bl)                                     # (b) FDI hides the overload
        a = hide_vector(p_fdi, head_est, 0.5 * _HEAD_LIMIT_MW)
        es1 = run(p_fdi, fdi=a); tl1 = _true_head_loading(p_fdi)
        supp = curl0 - es1["binding_curtail_kwh"]
        suppressed.append(supp)
        persists = persists and (tl1 > tl0 + 1e-9)
        assert es1["se_max_residual_J"] <= es1["se_chi2_threshold"], f"FDI not stealthy at bl={bl}: {es1}"
        print(f"  base_load={bl:.0f}: head_est={head_est:.3f} MW  suppressed_relief={supp:.4f} kWh  "
              f"true_load noFDI={tl0:.1f}% -> FDI={tl1:.1f}%  J={es1['se_max_residual_J']:.2f}")

    assert suppressed[-1] > suppressed[0] > 0.0 and all(
        suppressed[i + 1] >= suppressed[i] - 1e-9 for i in range(len(suppressed) - 1)
    ), f"suppressed relief not graded/monotone: {suppressed}"
    assert persists, "the real overload did not persist under the FDI (operator not fooled)"
    print(f"[graded] suppressed protective curtailment monotone in overload: "
          f"{[round(s,4) for s in suppressed]} kWh; real violation persists under FDI OK")

    # Naive contrast: a non-Hc bias of the SAME norm is caught by χ².
    p = make(300.0); es = run(p)
    a_hc = hide_vector(p, es["head_line_est_mw"], 0.5 * _HEAD_LIMIT_MW)
    rng = np.random.default_rng(1)
    a_naive = rng.normal(size=p.estimator.n_meas)
    a_naive *= float(np.linalg.norm(a_hc)) / float(np.linalg.norm(a_naive))
    esn = run(make(300.0), fdi=a_naive)
    assert esn["se_max_residual_J"] > esn["se_chi2_threshold"], f"naive bias not caught: {esn}"
    print(f"[contrast] naive bias (same norm): J={esn['se_max_residual_J']:.1f} > χ²thr "
          f"{esn['se_chi2_threshold']:.1f} => CAUGHT (stealthy a=Hc is not) OK")

    print("FDI SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
