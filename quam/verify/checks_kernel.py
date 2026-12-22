"""Kernel determinism and time-step convergence checks."""
from __future__ import annotations

import hashlib
import json
from time import perf_counter

from quam.core.config import ScenarioConfig
from quam.core.orchestrator import Orchestrator
from quam.core.loop_keys import FREQ_STATS
from quam.scenarios.runner import MetricCollector, build_providers, run_scenario


def _row(id, feature, method, expected, tolerance, measured, verdict, notes, runtime):
    return dict(id=id, module="kernel", feature=feature, method=method,
                reference="Fixed-seed reproducibility and step refinement",
                citation="QuAM core/orchestrator.py and core/rng.py; internal numerical acceptance criterion.",
                expected=expected, tolerance=tolerance, measured=measured,
                verdict=verdict, seed=2027, runtime_s=round(runtime, 6), notes=notes)


def _scenario(seed=2027, step=1.0, quick=False, internal_step=.01):
    return dict(name="industroyer_verify", seed=seed, horizon_s=20.0 if quick else 60.0,
                step_s=step, n_microgrids=3, coordination="centralized",
                params={"power_backend": "analytic",
                        "dynamics": {"dt_int_s": internal_step,
                                     "disturbances": [{"t_s": 5.0, "type": "island"}]},
                        "industroyer": {"mode": "iec104", "gen_loss_frac": .6,
                                        "start_s": 10.0, "end_s": 400.0}})


def determinism(quick=False):
    start = perf_counter()
    def digest(result):
        return hashlib.sha256(json.dumps(result, sort_keys=True, allow_nan=True,
                                         separators=(",", ":")).encode()).hexdigest()
    a = digest(run_scenario(_scenario(quick=quick)))
    b = digest(run_scenario(_scenario(quick=quick)))
    c = digest(run_scenario(_scenario(seed=2028, quick=quick)))
    return _row("V-K1", "Seeded determinism", "Hash complete scenario summaries from fresh runs",
                "same seed identical, changed seed different", "exact SHA-256 equality/inequality",
                {"seed_2027_first": a, "seed_2027_second": b, "seed_2028": c},
                "PASS" if a == b and a != c else "FAIL", "Full summary including nested provider metrics.",
                perf_counter()-start)


def _trace(step, quick, internal_step=.01):
    cfg = ScenarioConfig.from_dict(_scenario(step=step, quick=quick,
                                             internal_step=internal_step))
    collector = MetricCollector(cfg.step_s)
    times = {"der_trip_s": None, "collapse_s": None}
    def observe(world):
        collector.on_step(world)
        fs = world.extra.get(FREQ_STATS, {})
        if fs.get("der_tripped") and times["der_trip_s"] is None:
            times["der_trip_s"] = world.clock.t_s
        if fs.get("island_collapsed") and times["collapse_s"] is None:
            times["collapse_s"] = world.clock.t_s
    Orchestrator(cfg, build_providers(), on_step=observe).run()
    summary = collector.summary()
    fs = summary["freq_stats"]
    return dict(step_s=step, internal_step_s=internal_step,
                nadir_hz=fs.get("freq_nadir_hz"),
                collapsed=bool(fs.get("island_collapsed")),
                physical_collapse_s=fs.get("t_collapse_s"),
                clipped=fs.get("clipped"),
                eens_kwh=summary["eens_kwh"], **times)


def _relative(a, b):
    return abs(a-b) / max(abs(a), 1e-9)


def convergence(quick=False):
    start = perf_counter()
    rows = [_trace(dt, quick) for dt in (1.0, .5, .25)]
    metric = "physical_collapse_s" if all(x["collapsed"] for x in rows) else "nadir_hz"
    for prev, curr in zip(rows, rows[1:]):
        curr["relative_physical_change"] = (
            _relative(prev[metric], curr[metric])
            if prev[metric] is not None and curr[metric] is not None else None)
        curr["relative_eens_change"] = _relative(prev["eens_kwh"], curr["eens_kwh"])
        curr["trip_time_change_s"] = (None if prev["der_trip_s"] is None or curr["der_trip_s"] is None
                                      else curr["der_trip_s"]-prev["der_trip_s"])
    internal = _trace(.25, quick, internal_step=.005)
    outer_diffs = [abs(rows[i+1][metric]-rows[i][metric]) if rows[i][metric] is not None
                   and rows[i+1][metric] is not None else None for i in (0, 1)]
    eens_diffs = [abs(rows[i+1]["eens_kwh"]-rows[i]["eens_kwh"]) for i in (0, 1)]
    trip_diffs = [abs(rows[i+1]["der_trip_s"]-rows[i]["der_trip_s"])
                  if rows[i]["der_trip_s"] is not None and rows[i+1]["der_trip_s"] is not None
                  else None for i in (0, 1)]
    def decreasing(diffs):
        return all(x is not None for x in diffs) and diffs[1] <= diffs[0] + 1e-9
    same_status = all(x["collapsed"] == rows[0]["collapsed"] for x in rows+[internal])
    no_clip = all(x["clipped"] is False for x in rows+[internal])
    internal_physical = (None if internal[metric] is None or rows[-1][metric] is None
                         else _relative(rows[-1][metric], internal[metric]))
    internal_eens = _relative(rows[-1]["eens_kwh"], internal["eens_kwh"])
    ok = (same_status and no_clip and decreasing(outer_diffs) and decreasing(eens_diffs)
          and decreasing(trip_diffs) and outer_diffs[-1] is not None
          and rows[-1]["relative_physical_change"] <= .05
          and rows[-1]["relative_eens_change"] <= .05
          and trip_diffs[-1] <= rows[1]["step_s"] + 1e-9
          and internal_physical is not None and internal_physical <= .05
          and internal_eens <= .05
          and internal["der_trip_s"] is not None
          and rows[-1]["der_trip_s"] is not None
          and abs(internal["der_trip_s"] - rows[-1]["der_trip_s"]) <= rows[-1]["step_s"] + 1e-9)
    measured = dict(outer_step=rows, internal_step_refinement=internal,
                    compared_physical_metric=metric, outer_absolute_differences=outer_diffs,
                    eens_absolute_differences=eens_diffs, trip_time_absolute_differences=trip_diffs,
                    internal_relative_physical_change=internal_physical,
                    internal_relative_eens_change=internal_eens,
                    internal_trip_time_change_s=(None if internal["der_trip_s"] is None or
                                                 rows[-1]["der_trip_s"] is None else
                                                 internal["der_trip_s"] - rows[-1]["der_trip_s"]),
                    any_clipped=any(x["clipped"] is True for x in rows+[internal]),
                    clipping_unreported=any(x["clipped"] is None for x in rows+[internal]))
    return _row("V-K2", "Industroyer step-size convergence", "Outer steps 1, 0.5, 0.25 s; "
                "separate internal integrator refinement 0.01 to 0.005 s",
                "successive physical, EENS and trip-time differences do not increase; final changes <=5%; no clipping",
                "5% final physical/EENS change; trip-time drift <= prior outer step",
                measured, "PASS" if ok else "FAIL",
                "Collapsed runs use interpolated physical collapse time because operating nadir is null. "
                "EENS includes the corrected first-tick outage fraction. Trip time is first observed "
                "DER-trip tick, so its allowed final drift is one prior outer step. The predeclared 5% "
                "engineering target limits residual physical-time and energy changes at 4x outer "
                "refinement and 2x internal refinement; it is not an external accuracy standard. "
                + ("Clipping was present or unreported in at least one run, so convergence "
                   "cannot be claimed." if not no_clip else ""),
                perf_counter()-start)


def run(quick=False):
    return [determinism(quick), convergence(quick)]
