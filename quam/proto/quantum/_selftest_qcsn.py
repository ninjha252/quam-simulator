"""Self-test for QCSN (networked QSTT) wired into the real
threat/defense/power provider chain (``MultiBusGPSSpoofThreatProvider`` +
``QCSNProvider`` via ``quam.scenarios.runner.build_providers``), not a
synthetic stand-in — mirrors ``quam/proto/quantum/_selftest_qstt.py``'s exact
scenario shape (``power_backend="solver"``, the same ``cigre_mv``/
``head_line_limit_mw=0.25``/``base_load_kw=150.0`` sizing that produces a REAL
binding overload worth hiding).

Proves the QCSN acceptance criteria
against the REAL T4/QSTT harness:

  1. Aggregate harm magnification (the WAN threat): a coordinated N=3-bus
     spoof, each bus individually chi2-invisible (as today's single-bus
     attacker already is), suppresses MATERIALLY MORE protective curtailment
     than one bus alone -- while the AGGREGATE stays chi2-blind
     (``last_J <= se_chi2_threshold``). Numbers are MEASURED, not hardcoded
     (a mandatory empirical check).
  2. FULL coverage restores baseline (the closure single-link QSTT already
     achieves, now at N buses): every covered+detected bus's contribution is
     subtracted -> clean z -> curtailment == the no-attack baseline.
  3. PARTIAL coverage leaves quantifiable residual harm (the load-bearing
     WAN-scale result): the un-covered bus's bias survives
     -> curtailment strictly between the full-coverage and no-coverage cases.
  4. Structural exclusion / correctness (unit-level, via ``qcsn_math``
     directly): a covered bus's contribution is exactly cancelled; an
     uncovered bus's is untouched; N=1 covered matches today's whole-vector
     pop (a regression guard -- QCSN generalizes single-link QSTT, does not
     replace it).
  5. No ground-truth peeking (AST): ``qcsn.py`` / ``qcsn_math.py`` /
     ``QCSNProvider`` / ``MultiBusGPSSpoofThreatProvider`` never reference
     ``is_attack``/``attack_label``.
  6. Byte-identity when unarmed + determinism.

Run:  python3 -m quam.proto.quantum._selftest_qcsn
"""
from __future__ import annotations

import inspect

# The N=3 bus set + budget_frac empirically verified (this build pass) to
# both (a) suppress materially more curtailment than any single bus and
# (b) stay aggregate chi2-blind on cigre_mv (MEASURED, not
# assumed): buses [0,1,2], budget_frac=0.7 -> aggregate last_J ~ 26.6 <
# se_chi2_threshold ~ 32.9. See Test 1 below for the live re-derivation.
_N_BUSES = [0, 1, 2]
_BUDGET_FRAC = 0.7
_SINGLE_BUS = 1  # matches est.adjacency_idx[0][0] -- the same default target QSTT/T4 use


def _params(extra: dict) -> dict:
    # Sized exactly like _selftest_gps_spoof.py's AT-T4-6 / _selftest_qstt.py's
    # own scenario: a REAL binding overload worth hiding.
    base = {
        "power_backend": "solver", "head_line_limit_mw": 0.25, "base_load_kw": 150.0,
        "ai_load_kw": 0.0, "import_cap_kw": 5000.0,
    }
    base.update(extra)
    return base


def _run(name: str, extra: dict) -> dict:
    from quam.scenarios.runner import run_scenario

    return run_scenario({
        "name": name, "feeder": "cigre_mv", "horizon_s": 10.0,
        "n_microgrids": 3, "coordination": "centralized", "params": _params(extra),
    })


def _check_aggregate_harm_magnification(base_curtail: float) -> tuple:
    """Test 1: N-bus spoof suppresses MORE than one bus, while
    the aggregate stays chi2-blind. Returns (c_1, c_N) for reuse by Test 3."""
    single = _run("qcsn_single", {
        "gps_spoof": {"mode": "stealthy_budget", "budget_frac": _BUDGET_FRAC, "target_bus_idx": _SINGLE_BUS},
    })
    multi = _run("qcsn_multi_none", {
        "gps_spoof_multi": {"mode": "stealthy_budget", "budget_frac": _BUDGET_FRAC, "buses": _N_BUSES},
    })
    c_1 = float(single["estimator_stats"]["binding_curtail_kwh"])
    c_N = float(multi["estimator_stats"]["binding_curtail_kwh"])
    J_N = float(multi["estimator_stats"].get("last_J", 1e9))
    thr = float(multi["estimator_stats"].get("se_chi2_threshold", 0.0))

    assert c_1 < base_curtail - 1e-6, f"single-bus spoof did not suppress curtailment: {c_1} vs {base_curtail}"
    assert c_N < c_1 - 1e-6, (
        f"N={len(_N_BUSES)}-bus aggregate spoof did NOT suppress materially more than "
        f"one bus: c_N={c_N} vs c_1={c_1}"
    )
    assert J_N <= thr, (
        f"MC-5 VIOLATED: the chosen {len(_N_BUSES)}-bus config is NOT aggregate chi2-blind "
        f"(J={J_N} > thr={thr}) -- the clean 'chi2-blind, QSTT-caught' property does not hold "
        f"for this bus set/budget; would need to reframe (see the covered-bus choice above)"
    )
    print(f"[1] aggregate harm magnification (N={len(_N_BUSES)} buses, budget_frac={_BUDGET_FRAC}, "
          f"MEASURED not hardcoded): single-bus suppressed {base_curtail - c_1:.4f} kWh "
          f"(base {base_curtail:.4f} -> {c_1:.4f}); N-bus suppressed {base_curtail - c_N:.4f} kWh "
          f"(base {base_curtail:.4f} -> {c_N:.4f}) -- {(base_curtail - c_N) / (base_curtail - c_1):.2f}x "
          f"worse; aggregate last_J={J_N:.2f} <= thr={thr:.2f} (still chi2-BLIND) OK")
    return c_1, c_N


def _check_full_coverage_restores_baseline(base_curtail: float) -> float:
    """Test 2: full N-bus coverage -> every contribution
    subtracted -> curtailment restored to the no-attack baseline."""
    full = _run("qcsn_full", {
        "gps_spoof_multi": {"mode": "stealthy_budget", "budget_frac": _BUDGET_FRAC, "buses": _N_BUSES},
        "qcsn": {"covered_buses": _N_BUSES},
    })
    c_full = float(full["estimator_stats"]["binding_curtail_kwh"])
    qcsn_stats = dict(full.get("qcsn_stats", {}) or {})
    assert qcsn_stats.get("n_covered") == len(_N_BUSES), f"expected {len(_N_BUSES)} covered, got {qcsn_stats}"
    assert qcsn_stats.get("n_detected") == len(_N_BUSES), f"expected all {len(_N_BUSES)} detected, got {qcsn_stats}"
    assert qcsn_stats.get("n_corrected") == len(_N_BUSES), f"expected all {len(_N_BUSES)} corrected, got {qcsn_stats}"
    assert abs(c_full - base_curtail) < 1e-6, (
        f"FULL coverage did not restore binding_curtail_kwh to the no-attack baseline: "
        f"{c_full} vs {base_curtail}"
    )
    print(f"[2] FULL coverage ({len(_N_BUSES)}/{len(_N_BUSES)} buses): every contribution subtracted -> "
          f"binding_curtail_kwh RESTORED to baseline ({c_full:.4f} == {base_curtail:.4f}); "
          f"qcsn_stats={qcsn_stats} OK")
    return c_full


def _check_partial_coverage_leaves_residual(base_curtail: float, c_1: float, c_N: float, c_full: float) -> None:
    """Test 3 (THE LOAD-BEARING RESULT): covering M<N buses
    subtracts only the covered contributions -> a REAL, quantifiable residual
    strictly between the full-coverage and no-coverage cases."""
    covered = _N_BUSES[:-1]  # M = N-1 of N covered; the last bus is un-instrumented
    partial = _run("qcsn_partial", {
        "gps_spoof_multi": {"mode": "stealthy_budget", "budget_frac": _BUDGET_FRAC, "buses": _N_BUSES},
        "qcsn": {"covered_buses": covered},
    })
    c_partial = float(partial["estimator_stats"]["binding_curtail_kwh"])
    qcsn_stats = dict(partial.get("qcsn_stats", {}) or {})
    assert qcsn_stats.get("n_covered") == len(covered)
    assert qcsn_stats.get("n_corrected") == len(covered), f"expected exactly the covered buses corrected: {qcsn_stats}"

    # binding_curtail_kwh is the PROTECTIVE curtailment that ACTUALLY FIRES --
    # higher == healthier (less suppressed, less harm). The ordering is
    # none(==c_N) < partial < full(~=base) -- partial coverage
    # sits strictly between full closure and the unmitigated aggregate attack.
    assert c_partial > c_N + 1e-6, (
        f"partial coverage should leave STRICTLY LESS suppression than no coverage at all: "
        f"c_partial={c_partial} vs c_N (no coverage)={c_N}"
    )
    assert c_partial < c_full - 1e-6, (
        f"partial coverage should leave STRICTLY MORE suppression than full coverage: "
        f"c_partial={c_partial} vs c_full={c_full}"
    )
    residual = c_full - c_partial
    assert residual > 1e-3, f"the partial-coverage residual should be REAL and quantifiable, got {residual} kWh"
    print(f"[3] PARTIAL coverage ({len(covered)}/{len(_N_BUSES)} buses, bus {_N_BUSES[-1]} "
          f"UN-instrumented): curtailment none={c_N:.4f} < partial={c_partial:.4f} < "
          f"full={c_full:.4f} (~=base={base_curtail:.4f}) kWh -- a REAL residual of {residual:.4f} kWh "
          f"survives from the one un-covered bus (the WAN-scale gap QCSN closes; qcsn_stats="
          f"{qcsn_stats}) OK")


def _check_structural_exclusion_unit_level() -> None:
    """Test 4: drive qcsn_math directly -- covered-bus exact
    cancellation, uncovered-bus survival, and the N=1-covered ==
    today's-whole-vector-pop regression guard. Delegates to the already-green
    qcsn_math self-test (checks [3]-[5] there) rather than duplicating it."""
    from quam.quantum.primitives._selftest_qcsn_math import main as qcsn_math_main

    rc = qcsn_math_main()
    assert rc == 0, "qcsn_math self-test failed (structural-exclusion checks)"
    print("[4] structural exclusion / correctness (delegated to qcsn_math self-test: exact "
          "covered-bus cancellation, uncovered-bus survival, N=1-covered == whole-vector-pop) OK")


def _check_baseline_absent_params_unaffected(base_curtail: float) -> None:
    a = _run("qcsn_absent_a", {})
    b = _run("qcsn_absent_b", {"qcsn": {}, "gps_spoof_multi": {}})
    c_a = float(a["estimator_stats"]["binding_curtail_kwh"])
    c_b = float(b["estimator_stats"]["binding_curtail_kwh"])
    assert abs(c_a - base_curtail) < 1e-9, "params['qcsn']/['gps_spoof_multi'] absent != no-attack baseline"
    assert abs(c_b - base_curtail) < 1e-9, "explicit empty params['qcsn']/['gps_spoof_multi'] != baseline"
    print(f"[5] baseline: qcsn/gps_spoof_multi absent (and explicit-empty) -> byte-identical "
          f"(1e-9 tol, pandapower solver float noise) OK")


def _check_determinism() -> None:
    s1 = _run("qcsn_det_1", {
        "gps_spoof_multi": {"mode": "stealthy_budget", "budget_frac": _BUDGET_FRAC, "buses": _N_BUSES},
        "qcsn": {"covered_buses": _N_BUSES[:-1]},
    })
    s2 = _run("qcsn_det_1", {
        "gps_spoof_multi": {"mode": "stealthy_budget", "budget_frac": _BUDGET_FRAC, "buses": _N_BUSES},
        "qcsn": {"covered_buses": _N_BUSES[:-1]},
    })
    d = abs(s1["estimator_stats"]["binding_curtail_kwh"] - s2["estimator_stats"]["binding_curtail_kwh"])
    assert d < 1e-9, f"not deterministic across identical-config runs: delta={d}"
    print("[6] determinism: identical config -> binding_curtail_kwh identical across independent "
          "runs (1e-9 tol, pandapower solver float noise) OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    import ast

    tree = ast.parse(src)
    return [node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in attr_names]


def _check_no_ground_truth_peeking() -> None:
    from quam.proto.quantum import qcsn as qcsn_module
    from quam.quantum.primitives import qcsn_math as qcsn_math_module
    from quam.threats import gps_spoof_multi as gps_spoof_multi_module

    for mod, label in ((qcsn_module, "qcsn.py"), (qcsn_math_module, "qcsn_math.py"),
                       (gps_spoof_multi_module, "gps_spoof_multi.py")):
        src = inspect.getsource(mod)
        hits = _attribute_accesses(src, {"is_attack", "attack_label"})
        assert not hits, f"{label} has REAL code-level attribute access(es) to {hits} (ground-truth peeking)"

    from quam.scenarios.runner import QCSNProvider
    src_provider = inspect.getsource(QCSNProvider)
    hits2 = _attribute_accesses(src_provider, {"is_attack", "attack_label"})
    assert not hits2, f"QCSNProvider has REAL code-level attribute access(es) to {hits2}"

    print("[7] no ground-truth peeking: qcsn.py + qcsn_math.py + gps_spoof_multi.py + "
          "QCSNProvider have ZERO real attribute-access to is_attack/attack_label "
          "(AST-based, comments/docstrings excluded) OK")


def main() -> int:
    try:
        import numpy  # noqa: F401
        import pandapower  # noqa: F401
    except Exception:
        print("QCSN SELFTEST SKIPPED (numpy/pandapower absent)")
        return 0

    base = _run("qcsn_base", {})
    base_curtail = base["estimator_stats"]["binding_curtail_kwh"]
    assert base_curtail > 0.0, (
        f"expected a REAL binding overload worth hiding at baseline, got {base_curtail} -- "
        f"test harness misconfigured"
    )

    c_1, c_N = _check_aggregate_harm_magnification(base_curtail)
    c_full = _check_full_coverage_restores_baseline(base_curtail)
    _check_partial_coverage_leaves_residual(base_curtail, c_1, c_N, c_full)
    _check_structural_exclusion_unit_level()
    _check_baseline_absent_params_unaffected(base_curtail)
    _check_determinism()
    _check_no_ground_truth_peeking()

    print("QCSN SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
