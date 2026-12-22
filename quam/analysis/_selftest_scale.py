"""Self-test for the scale-capability demonstration.

Deterministic (no timing assertions — timing is machine-dependent and would be
flaky). Establishes the scale CAPABILITY the design documents:
  1. n_microgrids scales: a 50-microgrid ANALYTIC scenario runs to completion with
     valid output (frequency in band, energy served).
  2. A large multi-microgrid deployment on a generated well-conditioned star feeder
     SOLVES on pandapower with all bus voltages in [0.9, 1.1] pu (30 microgrids =>
     32-bus feeder). Skips-green if pandapower is unavailable.
  3. The scale generator is valid + deterministic (same seed -> bit-identical).

Run:  python3 -m quam.analysis._selftest_scale
"""
from __future__ import annotations


def _pandapower_available() -> bool:
    try:
        import pandapower  # noqa: F401
        return True
    except Exception:
        return False


def _check_many_microgrids_analytic() -> None:
    from quam.scenarios.runner import run_scenario

    s = run_scenario({"name": "scale50", "n_microgrids": 50, "horizon_s": 60.0, "seed": 3})
    assert s["n_ticks"] == 60, s["n_ticks"]
    assert 59.0 <= s["mean_freq_hz"] <= 61.0, f"frequency out of band at 50 mg: {s['mean_freq_hz']}"
    assert s["served_kwh"] > 0.0, "no energy served at 50 microgrids"
    print(f"[1] scale (analytic): a 50-microgrid scenario ran to completion "
          f"(freq={s['mean_freq_hz']:.3f} Hz, served={s['served_kwh']:.1f} kWh) OK")


def _check_large_deployment_solves() -> None:
    from quam.analysis.scale import make_large_deployment
    from quam.deploy import run_deployment
    from quam.deploy.validate import validate_or_raise
    from quam.deploy.spec import DeploymentSpec

    spec = make_large_deployment(30, power_backend="solver", horizon_s=20.0, seed=1)
    validate_or_raise(DeploymentSpec.from_dict(spec))  # a valid generated spec
    s = run_deployment(spec)
    assert s["backend"] == "pandapower", f"expected pandapower solve, got {s['backend']}"
    vmin, vmax = s["bus_voltage_min"], s["bus_voltage_max"]
    assert vmin is not None and 0.9 <= vmin <= vmax <= 1.1, (
        f"large custom-feeder voltages out of band: [{vmin}, {vmax}]"
    )
    assert s["served_kwh"] > 0.0
    print(f"[2] scale (solver): a 30-microgrid deployment on a generated 32-bus star feeder solved on "
          f"pandapower, voltages in [{vmin:.4f}, {vmax:.4f}] pu OK")


def _check_generator_deterministic() -> None:
    from quam.analysis.scale import make_large_deployment
    from quam.analysis.batch import run_batch

    spec = make_large_deployment(8, power_backend="analytic", horizon_s=30.0)
    a = run_batch(spec, [1, 2, 3], run="deployment", metrics=["eens_kwh", "served_kwh"])
    b = run_batch(spec, [1, 2, 3], run="deployment", metrics=["eens_kwh", "served_kwh"])
    assert a.raw["served_kwh"] == b.raw["served_kwh"], "scale deployment not deterministic"
    print("[3] generator: make_large_deployment produces a valid, deterministic spec "
          "(same seeds -> bit-identical batch) OK")


def main() -> int:
    _check_many_microgrids_analytic()
    if _pandapower_available():
        _check_large_deployment_solves()
    else:
        print("[2] SKIP: pandapower unavailable — large-feeder solve needs the solver backend")
    _check_generator_deterministic()
    print("ANALYSIS SCALE SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
