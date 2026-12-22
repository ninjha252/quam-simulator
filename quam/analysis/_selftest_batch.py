"""Self-test for the statistical-rigor harness (multi-seed + CIs + sweep).

Checks:
  1. `aggregate` math: known values reproduce the textbook mean + Student-t CI
     (cross-checked against scipy when present); n<2 -> nan halfwidth.
  2. `run_batch` over multiple seeds: produces mean + CI per metric, a genuine
     across-seed spread (std>0 for a stochastic metric), and ci_low<=mean<=ci_high.
  3. Reproducibility: same (overrides, seeds) -> bit-identical aggregate.
  4. `sweep`: one BatchResult per swept value; a monotone response (more offered
     load -> higher EENS mean) recovered with CIs.
  5. Additive/no-touch: the harness only calls run_scenario (a fresh single run
     equals the batch's single-seed result exactly).

Run:  python3 -m quam.analysis._selftest_batch
"""
from __future__ import annotations

import math


def _check_aggregate_math() -> None:
    from quam.analysis.batch import aggregate

    vals = [10.0, 12.0, 14.0, 16.0, 18.0]  # mean 14, stdev 3.1623
    a = aggregate(vals, confidence=0.95)
    assert abs(a.mean - 14.0) < 1e-9, a.mean
    assert abs(a.std - 3.16227766) < 1e-6, a.std
    assert abs(a.sem - a.std / math.sqrt(5)) < 1e-12
    assert a.ci_low < a.mean < a.ci_high and a.ci_halfwidth > 0
    # cross-check the t critical value if scipy is present
    try:
        from scipy.stats import t as _t
        crit = float(_t.ppf(0.975, 4))
        assert abs(a.ci_halfwidth - crit * a.sem) < 1e-9, "t-interval halfwidth mismatch"
        assert a.ci_method == "t"
    except Exception:
        assert a.ci_method == "normal"
    # n<2: no CI
    one = aggregate([5.0])
    assert one.mean == 5.0 and math.isnan(one.ci_halfwidth) and one.n == 1
    print(f"[1] aggregate: mean=14 ±{a.ci_halfwidth:.4f} [{a.ci_low:.4f}, {a.ci_high:.4f}] "
          f"({a.ci_method}-interval, n=5); n<2 -> nan halfwidth OK")


def _check_run_batch() -> None:
    from quam.analysis.batch import run_batch

    ov = {"name": "batch_probe", "n_microgrids": 3, "horizon_s": 120.0,
          "params": {"highqber_test": False}}
    seeds = [1, 2, 3, 4, 5, 6, 7, 8]
    br = run_batch(ov, seeds, run="scenario", confidence=0.95)
    assert br.n == 8 and br.seeds == seeds
    assert "eens_kwh" in br.metrics and "mean_freq_hz" in br.metrics
    e = br.metrics["eens_kwh"]
    assert e.n == 8 and e.ci_low <= e.mean <= e.ci_high
    # A genuine across-seed spread exists for at least one stochastic metric.
    spreads = [m.std for m in br.metrics.values()]
    assert any(s > 0 for s in spreads), "no metric varied across seeds — batch is not sampling stochasticity"
    print(f"[2] run_batch (8 seeds): eens_kwh mean={e.mean:.4f} ±{e.ci_halfwidth:.4f} "
          f"[{e.ci_low:.4f}, {e.ci_high:.4f}]; genuine across-seed spread present OK")


def _check_reproducibility() -> None:
    from quam.analysis.batch import run_batch

    ov = {"name": "repro", "n_microgrids": 3, "horizon_s": 60.0}
    a = run_batch(ov, [11, 22, 33], run="scenario")
    b = run_batch(ov, [11, 22, 33], run="scenario")
    for k in a.metrics:
        assert a.metrics[k].mean == b.metrics[k].mean, f"batch not reproducible on {k}"
        assert a.raw[k] == b.raw[k], f"raw per-seed values differ on {k}"
    print("[3] reproducibility: same (overrides, seeds) -> bit-identical aggregate + raw values OK")


def _check_single_seed_equals_direct() -> None:
    from quam.analysis.batch import run_batch
    from quam.scenarios.runner import run_scenario

    ov = {"name": "one", "n_microgrids": 3, "horizon_s": 60.0}
    direct = run_scenario({**ov, "seed": 42})["eens_kwh"]
    batched = run_batch(ov, [42], run="scenario").metrics["eens_kwh"].mean
    assert direct == batched, f"batch single-seed ({batched}) != direct run_scenario ({direct})"
    print("[4] additive/no-touch: a batch single-seed result equals a direct run_scenario call exactly OK")


def _check_parallel_equals_serial() -> None:
    """Parallel batching must be BIT-IDENTICAL to serial (each run is fully
    seed-determined + independent; results collected in seed order)."""
    from quam.analysis.batch import run_batch

    ov = {"name": "par", "n_microgrids": 3, "horizon_s": 90.0}
    seeds = [1, 2, 3, 4, 5, 6]
    serial = run_batch(ov, seeds, run="scenario", n_workers=1)
    parallel = run_batch(ov, seeds, run="scenario", n_workers=4)
    assert serial.seeds == parallel.seeds
    for k in serial.metrics:
        assert serial.raw[k] == parallel.raw[k], f"parallel raw values differ from serial on {k}"
        assert serial.metrics[k].mean == parallel.metrics[k].mean, f"parallel mean differs on {k}"
        assert serial.metrics[k].ci_halfwidth == parallel.metrics[k].ci_halfwidth, f"parallel CI differs on {k}"
    print(f"[6] parallel == serial: n_workers=4 reproduces n_workers=1 bit-for-bit over {len(seeds)} seeds "
          f"(deterministic; seed-order-preserving aggregation) OK")


def _check_sweep() -> None:
    from quam.analysis.batch import sweep

    # More microgrids -> more total load/generation; use a param that moves a metric
    # monotonically. Sweep the AI-load pulse magnitude via params: higher ai_load_kw
    # raises demand -> higher EENS mean.
    ov = {"name": "sweep_probe", "n_microgrids": 3, "horizon_s": 120.0, "params": {}}
    curve = sweep(ov, "params.ai_load_kw", [0.0, 60.0, 200.0], seeds=[1, 2, 3, 4],
                  run="scenario", metrics=["eens_kwh"])
    means = [curve[v].metrics["eens_kwh"].mean for v in [0.0, 60.0, 200.0]]
    assert means[0] <= means[1] <= means[2] + 1e-9, f"EENS not monotone in ai_load_kw: {means}"
    assert all(curve[v].n == 4 for v in curve), "each sweep point should aggregate all seeds"
    print(f"[5] sweep: EENS mean vs ai_load_kw = {[round(m,3) for m in means]} (monotone), "
          f"each a 4-seed mean±CI OK")


def main() -> int:
    _check_aggregate_math()
    _check_run_batch()
    _check_reproducibility()
    _check_single_seed_equals_direct()
    _check_parallel_equals_serial()
    _check_sweep()
    print("ANALYSIS BATCH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
