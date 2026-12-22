"""Multi-seed batch running + confidence intervals + sensitivity sweeps.

The statistical-rigor core: run a scenario (or deployment spec) across many
seeds and report, per metric, the **mean and a confidence interval** — turning a
single-seed number into a defensible estimate. Also a one-parameter
**sensitivity sweep** (a param's values × seeds → a mean±CI curve).

**Determinism / reproducibility.** Each run is fully determined by its integer
``seed`` (the whole simulator is deterministic per seed — `ScenarioConfig.seed`
→ `derive_rng`). ``run_batch`` sets a DISTINCT, reproducible seed per replicate,
so the batch is bit-reproducible: the same ``(overrides, seeds)`` always yields
the same aggregate. Runs are serial by default (deterministic and safe with the
SeQUeNCe subprocess backend); parallel batching is a follow-on.

**Additive / no-touch.** This module only *calls* `quam.scenarios.runner
.run_scenario` and `quam.deploy.run.run_deployment`; it never modifies them or
any provider, so the existing regression is unaffected.

CI method: a two-sided **Student-t interval** ``mean ± t_{n-1, (1+c)/2} · s/√n``
(the standard small-sample interval for a mean from `n` independent replicates;
Student 1908 / any simulation-output-analysis text, e.g. Law, *Simulation
Modeling and Analysis*). Uses ``scipy.stats.t`` when available; otherwise falls
back to the normal-approx critical value (``z``) with a flag in the result
(valid for large ``n``; slightly anticonservative for small ``n``).
"""
from __future__ import annotations

import copy
import math
import statistics
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# CI critical value (t if scipy present, else normal-approx z)
# ---------------------------------------------------------------------------

def _crit(confidence: float, dof: int) -> Tuple[float, str]:
    """Two-sided critical value for a mean CI at ``confidence`` with ``dof``
    degrees of freedom. Returns ``(crit, method)`` where method is ``"t"`` or
    ``"normal"``."""
    p = 1.0 - (1.0 - confidence) / 2.0  # upper tail prob, e.g. 0.975 for 95%
    try:
        from scipy.stats import t as _t  # type: ignore
        return float(_t.ppf(p, max(1, dof))), "t"
    except Exception:
        return float(statistics.NormalDist().inv_cdf(p)), "normal"


# ---------------------------------------------------------------------------
# Per-metric aggregate
# ---------------------------------------------------------------------------

@dataclass
class MetricStats:
    """Aggregate statistics for one metric across ``n`` seeds."""
    mean: float
    std: float           # sample standard deviation (n-1), 0.0 if n<2
    sem: float           # standard error of the mean, 0.0 if n<2
    ci_low: float
    ci_high: float
    ci_halfwidth: float  # nan if n<2
    n: int
    min: float
    max: float
    ci_method: str       # "t" | "normal"
    confidence: float

    def as_dict(self) -> Dict[str, Any]:
        return {
            "mean": self.mean, "std": self.std, "sem": self.sem,
            "ci_low": self.ci_low, "ci_high": self.ci_high,
            "ci_halfwidth": self.ci_halfwidth, "n": self.n,
            "min": self.min, "max": self.max,
            "ci_method": self.ci_method, "confidence": self.confidence,
        }


def aggregate(values: Sequence[float], confidence: float = 0.95) -> MetricStats:
    """Mean + a two-sided ``confidence`` CI for one metric over ``values``.

    **Disclosed limitation:** this is a
    *symmetric* Student-t interval for the MEAN. For a **non-negative** metric
    (e.g. EENS) with a small ``n`` and a mean near 0, ``ci_low`` can come out
    **below 0** — a physically-impossible-looking but statistically-correct
    artifact of the symmetric normal/t approximation (the interval covers the
    unknown mean, not the metric's support). It is NOT clipped, because clipping
    would misstate the interval; if a strictly-in-support interval matters for a
    bounded metric, use a bootstrap CI instead. Read ``ci_low`` as "the mean is
    plausibly this low," not "the metric reached this value."
    """
    vals = [float(v) for v in values]
    n = len(vals)
    if n == 0:
        raise ValueError("aggregate: need at least one value")
    mean = statistics.fmean(vals)
    lo, hi = min(vals), max(vals)
    if n < 2:
        return MetricStats(mean, 0.0, 0.0, mean, mean, float("nan"), n, lo, hi, "none", confidence)
    std = statistics.stdev(vals)
    sem = std / math.sqrt(n)
    crit, method = _crit(confidence, n - 1)
    half = crit * sem
    return MetricStats(mean, std, sem, mean - half, mean + half, half, n, lo, hi, method, confidence)


# ---------------------------------------------------------------------------
# Batch result
# ---------------------------------------------------------------------------

@dataclass
class BatchResult:
    """The aggregate of running one scenario/spec across ``seeds``."""
    metrics: Dict[str, MetricStats]
    seeds: List[int]
    raw: Dict[str, List[float]] = field(default_factory=dict)  # metric -> per-seed values
    n: int = 0

    def mean(self, metric: str) -> float:
        return self.metrics[metric].mean

    def ci(self, metric: str) -> Tuple[float, float]:
        m = self.metrics[metric]
        return (m.ci_low, m.ci_high)

    def summary_table(self, metrics: Optional[Sequence[str]] = None) -> str:
        """A compact human-readable ``metric: mean ±halfwidth [lo, hi] (n)`` table."""
        keys = list(metrics) if metrics else sorted(self.metrics)
        lines = [f"batch over {self.n} seeds {self.seeds}:"]
        for k in keys:
            if k not in self.metrics:
                continue
            m = self.metrics[k]
            hw = "nan" if math.isnan(m.ci_halfwidth) else f"{m.ci_halfwidth:.4g}"
            lines.append(f"  {k:>26}: {m.mean:.6g} ±{hw}  [{m.ci_low:.6g}, {m.ci_high:.6g}]  (n={m.n})")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------

def _resolve_run_fn(run: str) -> Callable[[Any], Dict[str, Any]]:
    if run == "scenario":
        from ..scenarios.runner import run_scenario
        return run_scenario
    if run == "deployment":
        from ..deploy.run import run_deployment
        return run_deployment
    raise ValueError(f"run must be 'scenario' or 'deployment', got {run!r}")


def _quantum_backend(overrides: Any, run: str) -> str:
    """The quantum backend a run will use (to guard parallel SeQUeNCe spawning)."""
    if run == "deployment" and not isinstance(overrides, dict):
        return str(getattr(overrides, "quantum_backend", "analytic"))
    d = dict(overrides) if isinstance(overrides, dict) else {}
    # run_scenario reads params["quantum_backend"]; deployment dicts carry it top-level.
    params = d.get("params", {}) if isinstance(d.get("params"), dict) else {}
    return str(d.get("quantum_backend", params.get("quantum_backend", "analytic")))


def _run_one(packed: Tuple[Any, ...]) -> Dict[str, Any]:
    """Top-level (picklable) worker: run ONE seed and return its summary. Must be
    module-level so ``ProcessPoolExecutor`` can pickle it. An optional 4th element
    ``summary_fn`` (a picklable module-level callable) maps the raw summary to the
    flat numeric dict that gets aggregated (default ``None`` = the summary as is)."""
    overrides, seed, run = packed[0], packed[1], packed[2]
    summary_fn = packed[3] if len(packed) > 3 else None
    run_fn = _resolve_run_fn(run)
    out = run_fn(_with_seed(overrides, seed, run))
    return summary_fn(out) if summary_fn is not None else out


def _with_seed(overrides: Any, seed: int, run: str) -> Any:
    """Return a deep copy of ``overrides`` with its top-level ``seed`` set.

    For ``run='scenario'`` overrides is a dict (``run_scenario`` reads
    ``seed``). For ``run='deployment'`` overrides is a spec dict/DeploymentSpec;
    a dict gets ``seed`` set, a DeploymentSpec is copied with ``seed`` set."""
    if run == "deployment" and not isinstance(overrides, dict):
        # DeploymentSpec (or a path str — a path can't be reseeded, so require a dict/spec).
        from ..deploy.spec import DeploymentSpec
        if isinstance(overrides, DeploymentSpec):
            spec = copy.deepcopy(overrides)
            spec.seed = int(seed)
            return spec
        raise TypeError(
            "run_batch(run='deployment') needs a dict or DeploymentSpec so the seed can be varied, "
            f"got {type(overrides)!r} (load a YAML path into a DeploymentSpec first)"
        )
    d = copy.deepcopy(dict(overrides))
    d["seed"] = int(seed)
    return d


def run_batch(
    overrides: Any,
    seeds: Sequence[int],
    *,
    run: str = "scenario",
    confidence: float = 0.95,
    metrics: Optional[Sequence[str]] = None,
    n_workers: int = 1,
    summary_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> BatchResult:
    """Run ``overrides`` once per seed and aggregate each numeric metric to a
    mean + ``confidence`` CI.

    Parameters
    ----------
    overrides : dict | DeploymentSpec
        A ``run_scenario`` overrides dict (``run='scenario'``) or a deployment
        spec dict / :class:`~quam.deploy.spec.DeploymentSpec` (``run='deployment'``).
    seeds : sequence of int
        The replicate seeds (each an independent, reproducible run). Deduplicated,
        order preserved.
    run : {"scenario", "deployment"}
    confidence : float
        CI confidence level (e.g. 0.95).
    metrics : optional sequence of str
        Restrict aggregation to these metric keys; default = every numeric,
        non-bool metric present in every run's summary.
    n_workers : int
        Number of parallel worker processes (default 1 = serial). Parallel results
        are **bit-identical** to serial: each run is fully determined by its seed
        and independent, and per-seed summaries are collected in seed order before
        aggregation. **Guarded for the SeQUeNCe substrate:** if the run uses
        ``quantum_backend='sequence'`` (which spawns a worker subprocess per run),
        ``n_workers`` is forced to 1 to avoid multiplying orphaned workers.
    summary_fn : optional callable
        Applied to each per-run summary BEFORE aggregation (e.g. to lift nested
        values such as ``defense_kpis`` counts into top-level numeric metrics).
        Must be a picklable module-level function when ``n_workers > 1``. Default
        ``None`` leaves the summaries untouched (behaviour unchanged).
    """
    seen: set = set()
    seed_list: List[int] = []
    for s in seeds:
        si = int(s)
        if si not in seen:
            seen.add(si)
            seed_list.append(si)
    if not seed_list:
        raise ValueError("run_batch: need at least one seed")

    workers = max(1, int(n_workers))
    if workers > 1 and _quantum_backend(overrides, run) == "sequence":
        # Each SeQUeNCe run spawns its own worker subprocess; running many in
        # parallel would multiply worker processes. Serialize substrate runs.
        workers = 1

    packed = [(overrides, s, run) if summary_fn is None else (overrides, s, run, summary_fn)
              for s in seed_list]
    if workers > 1:
        from concurrent.futures import ProcessPoolExecutor
        with ProcessPoolExecutor(max_workers=min(workers, len(seed_list))) as ex:
            # executor.map preserves input (seed) order -> deterministic aggregation.
            per_run: List[Dict[str, Any]] = list(ex.map(_run_one, packed))
    else:
        per_run = [_run_one(p) for p in packed]

    # Which metrics to aggregate: numeric, non-bool, present in ALL runs.
    if metrics is not None:
        keys = list(metrics)
    else:
        common: Optional[set] = None
        for summ in per_run:
            numeric = {k for k, v in summ.items()
                       if isinstance(v, (int, float)) and not isinstance(v, bool)}
            common = numeric if common is None else (common & numeric)
        keys = sorted(common or set())

    raw: Dict[str, List[float]] = {}
    agg: Dict[str, MetricStats] = {}
    for k in keys:
        vals = [float(summ[k]) for summ in per_run if k in summ and
                isinstance(summ[k], (int, float)) and not isinstance(summ[k], bool)]
        if not vals:
            continue
        raw[k] = vals
        agg[k] = aggregate(vals, confidence)

    return BatchResult(metrics=agg, seeds=seed_list, raw=raw, n=len(seed_list))


def _set_param(overrides: Any, param_path: str, value: Any, run: str) -> Any:
    """Deep-copy ``overrides`` and set ``param_path`` (dot-path, e.g.
    ``params.gps_spoof.enabled`` or ``horizon_s``) to ``value``. For deployment
    DeploymentSpec inputs, only top-level attributes / ``threat``/``defense``
    dict keys are supported via dot-paths on the spec's dict form."""
    if run == "deployment" and not isinstance(overrides, dict):
        raise TypeError("sweep(run='deployment') needs a dict spec (not a DeploymentSpec) for param paths")
    d = copy.deepcopy(dict(overrides))
    parts = param_path.split(".")
    node = d
    for p in parts[:-1]:
        node = node.setdefault(p, {})
    node[parts[-1]] = value
    return d


def sweep(
    overrides: Any,
    param_path: str,
    values: Sequence[Any],
    seeds: Sequence[int],
    *,
    run: str = "scenario",
    confidence: float = 0.95,
    metrics: Optional[Sequence[str]] = None,
    n_workers: int = 1,
    summary_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[Any, BatchResult]:
    """Sensitivity sweep: for each ``value`` of ``param_path``, run a multi-seed
    batch and return ``{value: BatchResult}`` — a mean±CI curve vs the parameter.

    ``param_path`` is a dot-path into the overrides dict (e.g. ``"horizon_s"``,
    ``"n_microgrids"``, ``"params.gps_spoof.budget_frac"``). ``n_workers>1``
    parallelizes the seeds within each sweep point (bit-identical to serial)."""
    out: Dict[Any, BatchResult] = {}
    for v in values:
        ov = _set_param(overrides, param_path, v, run)
        out[v] = run_batch(ov, seeds, run=run, confidence=confidence, metrics=metrics,
                           n_workers=n_workers, summary_fn=summary_fn)
    return out


__all__ = ["BatchResult", "MetricStats", "aggregate", "run_batch", "sweep"]
