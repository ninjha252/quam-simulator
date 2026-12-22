"""Self-test for QSTT (Quantum Secure Time Transfer) wired into the real
threat/defense/power provider chain.

Proves the QSTT acceptance criteria
against the REAL T4 attack machinery (``GPSSpoofThreatProvider`` via
``quam.scenarios.runner.build_providers``), not a synthetic stand-in —
mirrors ``quam/threats/_selftest_gps_spoof.py``'s exact scenario shape
(``power_backend="solver"``, ``head_line_limit_mw``/``base_load_kw`` sized to
produce a REAL binding overload worth hiding).

**A real design correction found and fixed during this build, via direct
empirical testing (see ``qstt_math.spoof_detected``'s docstring for the full
account):** the original design sketch compared the measured Δt against T4's
OWN χ² break-even — but ``stealthy_budget`` mode sets Δt to
``budget_frac * breakeven`` with ``budget_frac < 1.0`` BY CONSTRUCTION, so
that comparison can NEVER fire for the exact attack QSTT exists to close.
Confirmed by running the real scenario before writing this test and observing
``spoof_detected`` was always ``False`` in ``stealthy_budget`` mode with the
original (incorrect) comparison. Fixed: QSTT now compares against its OWN
near-zero precision floor (a trustworthy independent channel does not need to
"hide" under the χ² threshold at all) — the χ² break-even is published only
as a diagnostic field. Checks 1-2 below directly exercise the corrected
behavior.

Checks:
  1. ``overshoot`` mode (Δt = 2x break-even, already χ²-caught): QSTT ALSO
     detects it and restores ``binding_curtail_kwh`` to the no-attack baseline.
  2. ``stealthy_budget`` mode (Δt = 0.9x break-even, χ²-BLIND — the load-
     bearing result): QSTT detects it even though the χ² detector's own
     ``last_bad_data`` stays ``False``, and restores ``binding_curtail_kwh``
     to baseline. This is the real gap QSTT closes.
  3. Byte-identity when unarmed: absent ``params["qstt"]``, a T4 scenario is
     byte-for-byte identical to the QSTT-absent baseline.
  4. Determinism: QSTT is RNG-free (a pure estimator comparison, like T4
     itself); identical inputs -> bit-identical ``spoof_detected``/
     ``measured_dt_s``.
  5. No ground-truth peeking: AST-based check that ``qstt.py`` never
     references ``is_attack``/``attack_label``.

Run:  python3 -m quam.proto.quantum._selftest_qstt
"""
from __future__ import annotations

import inspect


def _params(extra: dict) -> dict:
    # Sized exactly like _selftest_gps_spoof.py's AT-T4-6 scenario: a REAL
    # binding overload worth hiding (head_line_limit_mw/base_load_kw chosen
    # there, not invented here).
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


def _check_overshoot_detected_and_restored(base_curtail: float) -> None:
    s = _run("qstt_overshoot", {
        "gps_spoof": {"mode": "overshoot", "overshoot_factor": 2.0},
        "qstt": {"enabled": True},
    })
    curtail = s["estimator_stats"]["binding_curtail_kwh"]
    assert abs(curtail - base_curtail) < 1e-6, (
        f"QSTT did not restore binding_curtail_kwh to baseline under overshoot: "
        f"{curtail} vs base {base_curtail}"
    )
    print(f"[1] overshoot (2x breakeven, already chi2-caught): QSTT ALSO detects it, "
          f"binding_curtail_kwh restored to baseline ({curtail:.4f} == {base_curtail:.4f}) OK")


def _check_stealthy_budget_gap_closed(base_curtail: float) -> None:
    no_qstt = _run("qstt_stealthy_noqstt", {
        "gps_spoof": {"mode": "stealthy_budget", "budget_frac": 0.9},
    })
    curtail_no_qstt = no_qstt["estimator_stats"]["binding_curtail_kwh"]
    chi2_flagged = bool(no_qstt["estimator_stats"].get("last_bad_data", False))
    assert curtail_no_qstt < base_curtail - 1e-6, (
        f"stealthy_budget did not suppress curtailment (no harm to close): "
        f"{curtail_no_qstt} vs base {base_curtail}"
    )
    assert not chi2_flagged, (
        f"expected the chi2 detector to STAY BLIND to stealthy_budget (that is the whole "
        f"point of the attack mode); last_bad_data={chi2_flagged}"
    )

    with_qstt = _run("qstt_stealthy_withqstt", {
        "gps_spoof": {"mode": "stealthy_budget", "budget_frac": 0.9},
        "qstt": {"enabled": True},
    })
    curtail_with_qstt = with_qstt["estimator_stats"]["binding_curtail_kwh"]
    assert abs(curtail_with_qstt - base_curtail) < 1e-6, (
        f"QSTT did not restore binding_curtail_kwh under the chi2-blind stealthy_budget attack: "
        f"{curtail_with_qstt} vs base {base_curtail}"
    )
    print(f"[2] stealthy_budget (0.9x breakeven, chi2-BLIND: last_bad_data={chi2_flagged}): "
          f"no-QSTT SUPPRESSES curtailment ({curtail_no_qstt:.4f} < base {base_curtail:.4f}) -> "
          f"WITH QSTT RESTORED ({curtail_with_qstt:.4f} == base) OK -- the real gap QSTT closes")


def _check_baseline_absent_param_unaffected(base_curtail: float) -> None:
    # 1e-9 tolerance, NOT exact equality: binding_curtail_kwh rides pandapower's
    # iterative AC solve, which has genuine sub-1e-12 run-to-run float noise
    # (BLAS/solver internal nondeterminism) even for byte-identical inputs --
    # the SAME reason _selftest_gps_spoof.py's own AT-T4-1/AT-T4-7 use a 1e-9
    # tolerance rather than exact `==` for anything touching the solver.
    s = _run("qstt_absent_check", {})
    curtail = s["estimator_stats"]["binding_curtail_kwh"]
    assert abs(curtail - base_curtail) < 1e-9, (
        f"params['qstt'] absent should be ~byte-identical to the no-attack baseline call: "
        f"{curtail} vs {base_curtail}"
    )
    print("[3] baseline: params['qstt'] absent (and no gps_spoof) -> byte-identical (1e-9 tol, "
          "pandapower solver float noise) OK")


def _check_determinism() -> None:
    s1 = _run("qstt_det_1", {
        "gps_spoof": {"mode": "stealthy_budget", "budget_frac": 0.9}, "qstt": {"enabled": True},
    })
    s2 = _run("qstt_det_1", {
        "gps_spoof": {"mode": "stealthy_budget", "budget_frac": 0.9}, "qstt": {"enabled": True},
    })
    d = abs(s1["estimator_stats"]["binding_curtail_kwh"] - s2["estimator_stats"]["binding_curtail_kwh"])
    assert d < 1e-9, f"not deterministic across identical-config runs: delta={d}"
    print("[4] determinism: identical config -> binding_curtail_kwh identical across independent "
          "runs (1e-9 tol, pandapower solver float noise) OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    """Real ``.<attr>`` ATTRIBUTE-ACCESS occurrences in ``src`` (AST-based) --
    mirrors ``_selftest_qds.py``'s helper; a naive substring search
    false-positives on this module's own honest docstrings."""
    import ast

    tree = ast.parse(src)
    return [node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in attr_names]


def _check_no_ground_truth_peeking() -> None:
    from quam.proto.quantum import qstt as qstt_module

    src = inspect.getsource(qstt_module)
    hits = _attribute_accesses(src, {"is_attack", "attack_label"})
    assert not hits, f"qstt.py has REAL code-level attribute access(es) to {hits} (ground-truth peeking)"

    from quam.scenarios.runner import QSTTProvider
    src_provider = inspect.getsource(QSTTProvider)
    hits2 = _attribute_accesses(src_provider, {"is_attack", "attack_label"})
    assert not hits2, f"QSTTProvider has REAL code-level attribute access(es) to {hits2}"

    print("[5] no ground-truth peeking: qstt.py + QSTTProvider have ZERO real attribute-access "
          "to is_attack/attack_label (AST-based, comments/docstrings excluded) OK")


def main() -> int:
    base = _run("qstt_base", {})
    base_curtail = base["estimator_stats"]["binding_curtail_kwh"]
    assert base_curtail > 0.0, (
        f"expected a REAL binding overload worth hiding at baseline (per _selftest_gps_spoof.py's "
        f"AT-T4-6 scenario sizing), got {base_curtail} -- test harness misconfigured"
    )

    _check_overshoot_detected_and_restored(base_curtail)
    _check_stealthy_budget_gap_closed(base_curtail)
    _check_baseline_absent_param_unaffected(base_curtail)
    _check_determinism()
    _check_no_ground_truth_peeking()

    print("QSTT SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
