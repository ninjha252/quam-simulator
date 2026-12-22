"""Performance harness using timing proxies around unchanged providers."""
from __future__ import annotations

import json
import os
import platform
import statistics
import shutil
import copy
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from time import perf_counter

from quam.core.config import ScenarioConfig
from quam.core.orchestrator import Orchestrator
from quam.core.loop_keys import COMMS_STATS
from quam.scenarios.runner import build_providers

from . import report_dir


class TimingProxy:
    """Proxy preserves provider name/RNG stream and records step time."""
    def __init__(self, provider, sink):
        self.provider = provider
        self.name = provider.name
        self.sink = sink
        self.step_calls = 0

    def setup(self, scenario, rng):
        return self.provider.setup(scenario, rng)

    def step(self, world):
        start = perf_counter()
        self.step_calls += 1
        try:
            return self.provider.step(world)
        finally:
            self.sink[self.name] += perf_counter()-start

    def teardown(self):
        return self.provider.teardown()


def _machine():
    def sysctl(name):
        try:
            return subprocess.run(["sysctl", "-n", name], capture_output=True,
                                  text=True, timeout=2, check=True).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            return None
    cpu = sysctl("machdep.cpu.brand_string")
    physical = sysctl("hw.physicalcpu")
    ram = sysctl("hw.memsize")
    try:
        import psutil
        physical = physical or psutil.cpu_count(logical=False)
        ram = ram or psutil.virtual_memory().total
    except ImportError:
        pass
    if not cpu:
        try:
            info = subprocess.run(["system_profiler", "SPHardwareDataType", "-detailLevel", "mini"],
                                  capture_output=True, text=True, timeout=5, check=True).stdout
            cpu = next((line.split(":", 1)[1].strip() for line in info.splitlines()
                        if line.strip().startswith("Chip:")), None)
        except (OSError, subprocess.SubprocessError):
            pass
    return dict(cpu=cpu or platform.processor() or "unknown",
                logical_cores=os.cpu_count(), physical_cores=physical,
                ram_bytes=int(ram) if ram is not None else None, os=platform.platform(),
                python=sys.version, executable=sys.executable)


def _campus_config(n_microgrids, horizon_s, step_s, seed):
    """Scale the shipped campus archetype with repeated portfolio templates."""
    import yaml
    from quam.deploy.spec import DeploymentSpec
    from quam.deploy.validate import validate_or_raise
    source = Path(__file__).resolve().parents[1] / "deploy" / "examples" / "campus.yaml"
    original = yaml.safe_load(source.read_text())
    spec = copy.deepcopy(original)
    spec.update(name=f"campus_{n_microgrids}", seed=seed,
                horizon_s=horizon_s, step_s=step_s,
                power_backend="analytic", quantum_backend="analytic")
    spec["microgrids"] = []
    spec["feeder"]["buses"] = [copy.deepcopy(original["feeder"]["buses"][0])]
    spec["feeder"]["lines"] = []
    for i in range(n_microgrids):
        bus = f"b{i}"
        mg = copy.deepcopy(original["microgrids"][i % len(original["microgrids"])])
        mg["name"], mg["bus"] = f"mg{i}", bus
        for der in mg["ders"]:
            der["bus"] = bus
        spec["microgrids"].append(mg)
        node = copy.deepcopy(original["feeder"]["buses"][1])
        node["name"] = bus
        spec["feeder"]["buses"].append(node)
        line = copy.deepcopy(original["feeder"]["lines"][0])
        line.update(name=f"l{i}", from_bus="pcc" if i == 0 else f"b{i-1}", to_bus=bus)
        spec["feeder"]["lines"].append(line)
    spec["comms"]["qkd_links"] = [f"mg{i}-mg{i+1}" for i in range(n_microgrids-1)]
    dep = DeploymentSpec.from_dict(spec)
    validate_or_raise(dep)
    return dep.to_scenario_config()


def _run_one(*, n_microgrids=3, step_s=1.0, horizon_s=20.0,
             quantum_backend="analytic", seed=2027, industroyer=False,
             campus=False):
    params = {"quantum_backend": quantum_backend}
    if industroyer:
        params.update({"power_backend": "analytic",
                       "dynamics": {"disturbances": [{"t_s": 5.0, "type": "island"}]},
                       "industroyer": {"mode": "iec104", "gen_loss_frac": .6,
                                       "start_s": 10.0, "end_s": 400.0}})
    cfg = (_campus_config(n_microgrids, horizon_s, step_s, seed) if campus else
           ScenarioConfig(name="benchmark", seed=seed, n_microgrids=n_microgrids,
                          step_s=step_s, horizon_s=horizon_s,
                          coordination="centralized" if industroyer else "consensus",
                          params=params))
    sink = defaultdict(float)
    providers = build_providers(quantum_backend=quantum_backend)
    # Backend must be checked after setup, since the worker can fall back.
    proxy = [TimingProxy(p, sink) for p in providers]
    orch = Orchestrator(cfg, proxy)
    start = perf_counter()
    world = orch.run()
    wall = perf_counter()-start
    quantum = next((p.provider for p in proxy if p.name == "quantum"), None)
    power = next((p.provider for p in proxy if p.name == "power"), None)
    actual = getattr(quantum, "backend", "analytic")
    return dict(wall_s=wall, simulated_s=horizon_s,
                wall_per_sim_s=wall/horizon_s, n_microgrids=n_microgrids,
                step_s=step_s, quantum_requested=quantum_backend,
                scenario="campus_archetype_scaled" if campus else
                         "industroyer_verify" if industroyer else "baseline",
                quantum_actual=actual, configuration=cfg.to_dict(),
                power_provider_class=type(power).__name__ if power is not None else None,
                provider_step_s=dict(sink),
                provider_step_calls={p.name: p.step_calls for p in proxy},
                comms_work_counts=dict(world.extra.get(COMMS_STATS, {})),
                measurement_boundary="wall_s spans Orchestrator.run setup, all ticks, teardown; "
                                     "provider_step_s times provider.step only; no MetricCollector callback",
                provider_step_total_s=sum(sink.values()),
                setup_teardown_and_kernel_s=max(0, wall-sum(sink.values())))


def _figure(out, scaling):
    os.environ.setdefault("MPLCONFIGDIR", str(out))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return "matplotlib unavailable"
    fig, ax = plt.subplots(figsize=(5.5, 3.7))
    ax.plot([x["n_microgrids"] for x in scaling],
            [x["wall_per_sim_s"] for x in scaling], "o-")
    ax.set_xlabel("Microgrids"); ax.set_ylabel("Wall seconds / simulated second")
    ax.grid(True); fig.tight_layout(); fig.savefig(out/"bench_scaling.png", dpi=150); plt.close(fig)
    return None


def run(quick=False, out=None):
    started = perf_counter()
    out = Path(out) if out is not None else report_dir()
    out.mkdir(parents=True, exist_ok=True)
    old_mpl = os.environ.get("MPLCONFIGDIR")
    mpl_cache = None if old_mpl else tempfile.mkdtemp(prefix="quam-bench-mpl-", dir=None)
    if mpl_cache:
        os.environ["MPLCONFIGDIR"] = mpl_cache
    from quam.quantum.sequence_provider import _venv_python_path
    if Path(_venv_python_path()).exists():
        warm = subprocess.run([_venv_python_path(), "-c",
                               "from sequence.topology.node import QKDNode; "
                               "from sequence.qkd.BB84 import pair_bb84_protocols"],
                              capture_output=True, text=True, timeout=90)
        if warm.returncode:
            print(f"SeQUeNCe import warmup failed: {warm.stderr[-300:]}")
    horizon = 5 if quick else 30
    reference = [_run_one(horizon_s=horizon) for _ in range(3)]
    median = statistics.median(x["wall_per_sim_s"] for x in reference)
    share = defaultdict(float)
    for r in reference:
        for name, seconds in r["provider_step_s"].items():
            share[name] += seconds
    total_step = sum(share.values())
    provider_share = {name: seconds/total_step for name, seconds in sorted(share.items())} if total_step else {}
    scaling_horizon = 20 if quick else 120
    scaling_repetitions = 1 if quick else 3
    scaling = []
    for n in (1, 2, 4, 8, 16):
        reps = [_run_one(n_microgrids=n, horizon_s=scaling_horizon, campus=True)
                for _ in range(scaling_repetitions)]
        scaling.append(dict(n_microgrids=n, simulated_s=scaling_horizon, step_s=1.0,
                            repetitions=reps,
                            wall_per_sim_s=statistics.median(x["wall_per_sim_s"] for x in reps),
                            wall_s=statistics.median(x["wall_s"] for x in reps)))
    step_runs = [_run_one(step_s=step, horizon_s=20 if quick else 60,
                          industroyer=True) for step in (1.0, .5, .25)]
    sequence = None
    from quam.quantum.sequence_provider import _venv_python_path
    available = Path(_venv_python_path()).exists()
    if available:
        sequence = _run_one(n_microgrids=2, horizon_s=3 if quick else 6,
                            quantum_backend="sequence")
    analytic_short = _run_one(n_microgrids=2, horizon_s=3 if quick else 6,
                              quantum_backend="analytic")
    payload = dict(seed=2027, quick=quick, machine=_machine(),
                   total_runtime_s=round(perf_counter()-started, 6),
                   reference_scenario=dict(n_microgrids=3, horizon_s=horizon, step_s=1,
                                           quantum_backend="analytic",
                                           configuration=reference[0]["configuration"],
                                           configured_active_providers=["quantum", "comms", "defense", "power"],
                                           installed_provider_names=list(reference[0]["provider_step_calls"]),
                                           work_counts=reference[0]["comms_work_counts"],
                                           provider_step_calls=reference[0]["provider_step_calls"],
                                           measurement_boundary=reference[0]["measurement_boundary"]),
                   reference_runs=reference, median_wall_per_sim_s=median,
                   provider_step_time_share=provider_share,
                   scaling=scaling, scaling_horizon_s=scaling_horizon,
                   scaling_repetitions=scaling_repetitions, step_size=step_runs,
                   quantum_short=dict(analytic=analytic_short, sequence=sequence,
                                      sequence_venv_available=available,
                                      status=("SKIPPED: worker venv absent" if not available else
                                              "measured" if sequence["quantum_actual"] == "sequence"
                                              else "FAIL: worker fell back")))
    table = ["# Performance", "", f"Seed: 2027. Quick: {quick}.", "",
             f"Reference median: {median:.6g} wall s / simulated s (3 runs).", "",
             "Reference: 3 microgrids, analytic quantum and power, no attack or optional mode; "
             "all installed providers are stepped, many optional ones are inert.",
             f"Calls per installed provider: {reference[0]['provider_step_calls']}.",
             f"Communications work counts: {reference[0]['comms_work_counts']}.",
             "Timing: Orchestrator.run includes setup, all ticks and teardown; provider shares "
             "time step() only. No MetricCollector callback.", "",
             "## Provider step share", "", "| Provider | Fraction of timed step wall time |", "|---|---:|"]
    table += [f"| {k} | {v:.4f} |" for k,v in provider_share.items()]
    table += ["", "## Scaling, campus archetype portfolios on a growing radial feeder", "",
              f"{scaling_repetitions} repetitions of {scaling_horizon} simulated seconds; median shown.", "",
              "| Microgrids | Wall s / simulated s |", "|---:|---:|"]
    table += [f"| {x['n_microgrids']} | {x['wall_per_sim_s']:.6g} |" for x in scaling]
    table += ["", "## Step size, Industroyer scenario used by V-K2", "",
              "| Step (s) | Wall (s) |", "|---:|---:|"]
    table += [f"| {x['step_s']} | {x['wall_s']:.6g} |" for x in step_runs]
    table += ["", "## Quantum backend short run", "",
              f"Analytic: {analytic_short['wall_s']:.6g} s; SeQUeNCe: "
              + (f"{sequence['wall_s']:.6g} s ({sequence['quantum_actual']})" if sequence else "SKIPPED (venv absent)"),
              "", "Provider share excludes setup, teardown and orchestration. Full wall time includes them.",
              "Scaling repeats the three shipped campus portfolio templates, adds one bus/line per microgrid, "
              "and uses the analytic power backend to isolate in-process scaling from AC solver setup.", ""]
    (out/"bench_table.md").write_text("\n".join(table))
    figure_error = _figure(out, scaling)
    if figure_error:
        print(figure_error)
    payload["total_runtime_s"] = round(perf_counter()-started, 6)
    (out/"bench.json").write_text(json.dumps(payload, indent=2, allow_nan=True)+"\n")
    if old_mpl is None:
        os.environ.pop("MPLCONFIGDIR", None)
    else:
        os.environ["MPLCONFIGDIR"] = old_mpl
    if mpl_cache:
        shutil.rmtree(mpl_cache, ignore_errors=True)
    return payload


def main(quick=False):
    payload = run(quick=quick)
    print(f"Performance median {payload['median_wall_per_sim_s']:.6g} wall s/s; reports in {report_dir()}")
    return 0 if payload["quantum_short"]["status"] != "FAIL: worker fell back" else 1


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    raise SystemExit(main(parser.parse_args().quick))
