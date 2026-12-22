"""Standalone self-test for QCKA (Quantum Conference Key Agreement, N=3
scoped).

Two outcomes, both exit 0 (skip-green when the dedicated SeQUeNCe venv is
absent — GHZ generation has no analytic-backend equivalent at all, confirmed
by the prototype, so there is no meaningful fallback path to test),
mirroring ``quam/quantum/_selftest_sequence_entangle.py``'s own structure.
Exercises the acceptance tests from
the QCKA design:

  * **venv present** ->
      1. (math reference points) delegated to
         ``quam.quantum.primitives._selftest_qcka_math`` — the literature-
         cited rate formula, run standalone, no substrate dependency.
      2. Real-substrate: the fused GHZ produces a genuine, nonzero conference
         key. ``ghz_fidelity`` matches the deterministic ``f1*f2*degradation``
        formula EXACTLY (the same structural guard the swap-fidelity
         fidelity); ``ghz_qz``/``ghz_qx`` stay small (genuineness proxy —
         far below the ~50% a classical-correlation illusion would show);
         the resulting conference-key rate is > 0 and the pool's
         ``level_bits`` genuinely grows.
      3. The rigorous GHZ-genuineness discriminating test (the prototype's own
         method, carried forward): in the NOISELESS limit
         (``memory_fidelity=1.0``), Z-basis correlation and X-basis parity
         must be EXACTLY perfect (zero disagreements/zero odd-parity) — ruling
         out "looks correlated but is classically simulable," not just
         "small enough." Run via a direct venv-python subprocess invoking
         ``worker.py`` (mirroring ``_selftest_sequence_entangle.py``'s own
         ``subprocess.run([sp._venv_python_path(), "-c", script])`` pattern
         for checks the provider's public API does not expose raw counts for).
      4. Determinism: two independent same-seed runs give bit-identical final
         conference-key pool state.
      5. Byte-identity when unarmed: absent ``quantum_ghz_link``/``qcka``,
         a scenario's ``eens_kwh`` is identical to the same scenario with
        neither param set (the same guarantee the entanglement link makes).
      6. No ground-truth peeking: AST-based check that ``qcka.py`` and
         ``QCKAProvider`` never reference ``is_attack``/``attack_label``.
  * **venv absent** -> skip-green (prints the fallback message, returns 0).

Run:  python3 -m quam.proto.quantum._selftest_qcka
"""
from __future__ import annotations

import inspect
import os
import subprocess
from pathlib import Path

from quam.quantum import sequence_provider as sp


def _venv_available() -> bool:
    return os.path.exists(sp._venv_python_path())


def _check_math_reference_points() -> None:
    from quam.quantum.primitives._selftest_qcka_math import main as qcka_math_main

    rc = qcka_math_main()
    assert rc == 0, "qcka_math self-test failed"
    print("[1] qcka_math reference points (delegated to _selftest_qcka_math.py) OK")


def _run_qcka_scenario(seed: int, horizon_s: float = 8.0):
    from quam.scenarios.runner import run_scenario

    return run_scenario({
        "name": f"qcka_selftest_{seed}", "n_microgrids": 3, "horizon_s": horizon_s, "step_s": 1.0,
        "seed": seed,
        "params": {
            "quantum_backend": "sequence",
            "quantum_ghz_link": "mg1-mg2",
            "qcka": {"enabled": True},
        },
    })


def _qcka_stats_from_run(seed: int, horizon_s: float = 8.0):
    """Drives the real provider chain directly (mirrors run_scenario, but
    exposes world.extra["qcka_stats"] which the summary dict doesn't surface).
    Tears down the quantum provider explicitly (leaked-worker discipline).
    """
    from quam.core.config import ScenarioConfig
    from quam.scenarios.runner import build_providers, MetricCollector
    from quam.core.orchestrator import Orchestrator

    cfg = ScenarioConfig.from_dict({
        "name": f"qcka_debug_{seed}", "n_microgrids": 3, "horizon_s": horizon_s, "step_s": 1.0,
        "seed": seed,
        "params": {
            "quantum_backend": "sequence",
            "quantum_ghz_link": "mg1-mg2",
            "qcka": {"enabled": True},
        },
    })
    providers = build_providers(power_backend="analytic", quantum_backend="sequence")
    collector = MetricCollector(step_s=cfg.step_s)
    orch = Orchestrator(cfg, providers, on_step=collector.on_step)
    try:
        world = orch.run()
        return dict(world.extra.get("qcka_stats") or {})
    finally:
        for p in providers:
            td = getattr(p, "teardown", None)
            if callable(td):
                td()


def _check_real_substrate_nonzero_key(expected_fidelity: float) -> None:
    stats = _qcka_stats_from_run(seed=101)
    assert stats, "expected non-empty qcka_stats -- QCKAProvider did not activate"

    fid = stats.get("last_ghz_fidelity")
    assert fid is not None, f"no GHZ fusion completed in the test horizon: {stats}"
    assert abs(fid - expected_fidelity) < 1e-9, (
        f"AT-QCKA-fidelity FAILED: observed ghz_fidelity={fid} does not match the expected "
        f"f1*f2*degradation={expected_fidelity}"
    )

    q_z, q_x = stats.get("last_q_z"), stats.get("last_q_x")
    assert q_z is not None and q_x is not None, f"expected real measured Q_Z/Q_X, got {stats}"
    assert 0.0 <= q_z < 0.15 and 0.0 <= q_x < 0.15, (
        f"Q_Z/Q_X out of the expected small-noise range (genuineness proxy -- a classical-"
        f"correlation illusion would show ~0.5): q_z={q_z} q_x={q_x}"
    )

    assert stats["level_bits"] > 0.0, f"conference-key pool never grew: {stats}"
    assert stats["total_completions_seen"] > 0

    print(f"[2] real substrate: ghz_fidelity={fid:.5f} matches f1*f2*degradation EXACTLY; "
          f"q_z={q_z:.4f} q_x={q_x:.4f} (small, genuine); conference-key pool "
          f"level_bits={stats['level_bits']:.2f} > 0 (real, nonzero key material) OK")


def _check_ghz_genuineness_discriminating_test() -> None:
    """Noiseless-limit discriminating test (the prototype's own method), run via
    a direct venv-python subprocess (the provider's public API only exposes
    aggregate rates, not raw Z-disagree/X-odd-parity counts)."""
    worker_dir = Path(__file__).resolve().parents[2] / "quantum" / "sequence_worker"
    script = f"import sys\nsys.path.insert(0, {str(worker_dir)!r})\n" + """
import worker as w

wk = w.Worker()
resp = wk.setup({
    "cmd": "setup", "seed": 555, "links": ["mg1-mg2"], "ghz_links": ["mg1-mg2"],
    "distance_km": {"mg1-mg2": 5.0}, "attenuation_db_per_km": 0.2,
    "polarization_fidelity": 0.97, "frequency_hz": 1000000.0, "mean_photon_num": 0.1,
    "key_length_bits": 256, "step_s": 1.0,
    "memory_fidelity": 1.0,
})
assert resp["ok"] and resp["n_ghz_links"] == 1
gls = wk.ghz_links["mg1-mg2"]
for t in (1.0, 2.0):
    wk.step({"cmd": "step", "t_s": t, "perturbations": {}})
assert gls.n_z_samples > 20 and gls.n_x_samples > 20, f"too few samples: {gls.n_z_samples},{gls.n_x_samples}"
print(f"RESULT n_z_samples={gls.n_z_samples} n_z_disagree={gls.n_z_disagree} "
      f"n_x_samples={gls.n_x_samples} n_x_odd_parity={gls.n_x_odd_parity} "
      f"fidelity={gls.last_ghz_fidelity}")
assert gls.n_z_disagree == 0, f"noiseless limit must give PERFECT Z-correlation, got {gls.n_z_disagree}"
assert gls.n_x_odd_parity == 0, f"noiseless limit must give PERFECT X-parity, got {gls.n_x_odd_parity}"
assert abs(gls.last_ghz_fidelity - 0.95) < 1e-9
print("GENUINENESS_OK")
"""
    result = subprocess.run(
        [sp._venv_python_path(), "-c", script], capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, (
        f"GHZ genuineness discriminating subprocess failed (rc={result.returncode}):\n"
        f"stdout={result.stdout}\nstderr={result.stderr}"
    )
    assert "GENUINENESS_OK" in result.stdout, f"unexpected output: {result.stdout}"
    print(f"[3] GHZ genuineness (noiseless limit, direct worker subprocess): PERFECT Z-correlation "
          f"AND X-parity (rules out a classical-correlation illusion) -- {result.stdout.strip().splitlines()[0]} OK")


def _check_determinism() -> None:
    stats1 = _qcka_stats_from_run(seed=202, horizon_s=5.0)
    stats2 = _qcka_stats_from_run(seed=202, horizon_s=5.0)
    assert stats1.get("level_bits") == stats2.get("level_bits"), (
        f"not deterministic across identical-seed runs: {stats1} vs {stats2}"
    )
    assert stats1.get("total_completions_seen") == stats2.get("total_completions_seen")
    print(f"[4] determinism: identical seed -> bit-identical conference-key pool state "
          f"(level_bits={stats1.get('level_bits')}) across independent runs OK")


def _check_baseline_absent_params_unaffected() -> None:
    from quam.scenarios.runner import run_scenario

    a = run_scenario({"name": "qcka_absent_a", "n_microgrids": 3})
    b = run_scenario({"name": "qcka_absent_a", "n_microgrids": 3, "params": {}})
    assert a["eens_kwh"] == b["eens_kwh"], "explicit empty params differs from absent"
    print("[5] baseline: quantum_ghz_link/qcka absent -> byte-identical OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    import ast

    tree = ast.parse(src)
    return [node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in attr_names]


def _check_no_ground_truth_peeking() -> None:
    from quam.proto.quantum import qcka as qcka_module

    src = inspect.getsource(qcka_module)
    hits = _attribute_accesses(src, {"is_attack", "attack_label"})
    assert not hits, f"qcka.py has REAL code-level attribute access(es) to {hits} (ground-truth peeking)"

    from quam.scenarios.runner import QCKAProvider
    src_provider = inspect.getsource(QCKAProvider)
    hits2 = _attribute_accesses(src_provider, {"is_attack", "attack_label"})
    assert not hits2, f"QCKAProvider has REAL code-level attribute access(es) to {hits2}"

    print("[6] no ground-truth peeking: qcka.py + QCKAProvider have ZERO real attribute-access "
          "to is_attack/attack_label (AST-based, comments/docstrings excluded) OK")


def main() -> int:
    if not _venv_available():
        print("sequence_worker venv not found -- skip-green (GHZ generation has no analytic-"
              "backend equivalent; QCKA self-test cannot exercise anything meaningful without "
              "the real substrate)")
        return 0

    _check_math_reference_points()

    # Deterministic fidelity formula (same reasoning as _selftest_qcka_math.py's
    # own mandated-mem_fidelity check): mem_fidelity=0.98 (worker.py's default).
    expected_fidelity = 0.98 ** 2 * 0.95
    _check_real_substrate_nonzero_key(expected_fidelity)
    _check_ghz_genuineness_discriminating_test()
    _check_determinism()
    _check_baseline_absent_params_unaffected()
    _check_no_ground_truth_peeking()

    print("QCKA SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
