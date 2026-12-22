"""Run every verification check and write a machine-readable table and figures."""
from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from time import perf_counter

from . import report_dir
from . import checks_power, checks_comms, checks_quantum, checks_kernel, checks_existing


CHECKS = [
    ("V-P1", "power", checks_power.swing), ("V-P2", "power", checks_power.trips),
    ("V-P3", "power", checks_power.ufls), ("V-P4", "power", checks_power.ac_flow),
    ("V-C1", "comms", checks_comms.queue_formula),
    ("V-C1E", "comms", checks_comms.queue), ("V-C2", "comms", checks_comms.classes),
    ("V-Q1", "quantum", checks_quantum.qkd), ("V-Q2", "quantum", checks_quantum.finite_key),
    ("V-Q3", "quantum", checks_quantum.qsdc), ("V-PR1", "primitives", checks_quantum.qds),
    ("V-PR1D", "primitives", checks_quantum.qds_downgrade),
    ("V-PR1M", "primitives", checks_quantum.qds_malformed),
    ("V-H2", "hybrid", checks_quantum.kem),
    ("V-H2L", "hybrid", checks_quantum.kem_latency),
    ("V-K1", "kernel", checks_kernel.determinism),
    ("V-K2", "kernel", checks_kernel.convergence),
    ("V-D1", "defenses", checks_existing.defense),
    ("V-H1", "hybrid", checks_existing.ner),
]


def _failed_row(id, module, exc, runtime):
    return dict(id=id, module=module, feature="check execution", method="exception guard",
                reference="see check notes", citation="project review",
                expected=None, tolerance=None, measured=None, verdict="FAIL", seed=2027,
                runtime_s=round(runtime, 6), notes=f"Check raised {type(exc).__name__}: {exc}")


def _cell(x):
    if isinstance(x, (list, dict)):
        x = json.dumps(x, sort_keys=True, default=str)
    return str(x).replace("|", "\\|").replace("\n", " ")


FIELDS = ("id", "module", "feature", "method", "reference", "citation", "expected",
          "tolerance", "measured", "verdict", "seed", "runtime_s", "notes")


def markdown_table(rows):
    lines = ["| " + " | ".join(FIELDS) + " |",
             "|" + "|".join("---" for _ in FIELDS) + "|"]
    lines += ["| " + " | ".join(_cell(row.get(field)) for field in FIELDS) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def _figures(rows, out):
    os.environ.setdefault("MPLCONFIGDIR", str(out))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return ["matplotlib unavailable; PNG figures not written"]
    by_id = {r["id"]: r for r in rows}
    notes = []
    q1 = by_id["V-Q1"].get("measured")
    if isinstance(q1, list) and q1:
        fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
        for backend in ("analytic", "sequence"):
            axes[0].plot([x["distance_km"] for x in q1],
                         [x[backend]["mean_rate_bps"] for x in q1], "o-", label=backend)
            axes[1].plot([x["distance_km"] for x in q1],
                         [x[backend]["mean_qber"] for x in q1], "o-", label=backend)
        axes[0].set_yscale("symlog", linthresh=1)
        axes[0].set_ylabel("Mean secret key rate (bit/s)")
        axes[1].set_ylabel("Mean QBER")
        for ax in axes:
            ax.set_xlabel("Fiber distance (km)"); ax.grid(True); ax.legend()
        fig.tight_layout(); fig.savefig(out/"qkd_distance.png", dpi=150); plt.close(fig)
    q3 = by_id["V-Q3"].get("measured")
    if isinstance(q3, dict) and q3.get("curve"):
        fig, ax = plt.subplots(figsize=(5, 3.6))
        ax.plot([x["distance_km"] for x in q3["curve"]],
                [x["rate_bps"] for x in q3["curve"]], label="M5 calibrated model")
        ax.scatter([x["distance_km"] for x in q3["points"]],
                   [x["published_rate_bps"] for x in q3["points"]], marker="x", s=60,
                   label="Zhang 2022 calibration anchors")
        ax.set_yscale("log"); ax.set_xlabel("Distance (km)"); ax.set_ylabel("Rate (bit/s)")
        ax.grid(True); ax.legend(); fig.tight_layout(); fig.savefig(out/"qsdc_distance.png", dpi=150)
        plt.close(fig)
    k2 = by_id["V-K2"].get("measured")
    if isinstance(k2, dict) and k2.get("outer_step"):
        outer = k2["outer_step"]
        fig, axes = plt.subplots(1, 2, figsize=(8, 3.5))
        physical_key = k2["compared_physical_metric"]
        for ax, key, ylabel in ((axes[0], physical_key,
                                 "Collapse time (s)" if physical_key == "physical_collapse_s" else "Nadir (Hz)"),
                                (axes[1], "eens_kwh", "EENS (kWh)")):
            ax.plot([x["step_s"] for x in outer], [x[key] for x in outer], "o-")
            ax.set_xlabel("Orchestrator step (s)"); ax.set_ylabel(ylabel); ax.grid(True)
        fig.tight_layout(); fig.savefig(out/"step_convergence.png", dpi=150); plt.close(fig)
    d1 = by_id["V-D1"].get("measured")
    if isinstance(d1, dict) and "qds" in d1:
        fig, ax = plt.subplots(figsize=(5, 4))
        for name, color in (("classical", "C0"), ("qds", "C1")):
            row = d1[name]
            x, y = row.get("false_allow_rate"), row.get("true_allow_rate")
            if x is not None and y is not None:
                ax.scatter([x], [y], s=70, label=name, color=color)
                ax.annotate(name, (x, y), xytext=(4, 4), textcoords="offset points")
        ax.set_xlim(-.05, 1.05); ax.set_ylim(-.05, 1.05)
        ax.set_xlabel("Forged-command admission"); ax.set_ylabel("Legitimate admission")
        ax.set_title("Two operating points")
        ax.grid(True); fig.tight_layout(); fig.savefig(out/"defense_operating_points.png", dpi=150); plt.close(fig)
    return notes


def run(quick=False, out=None):
    start = perf_counter()
    out = Path(out) if out is not None else report_dir()
    out.mkdir(parents=True, exist_ok=True)
    # pandapower imports matplotlib; warming a fresh home cache can exceed the
    # SeQUeNCe worker's fixed handshake timeout. Keep this cache temporary.
    old_mpl = os.environ.get("MPLCONFIGDIR")
    mpl_cache = None if old_mpl else tempfile.mkdtemp(prefix="quam-verify-mpl-", dir=None)
    if mpl_cache:
        os.environ["MPLCONFIGDIR"] = mpl_cache
    # The worker setup handshake has a fixed 10 s timeout. First importing
    # SeQUeNCe can build a matplotlib font cache for >10 s on this machine.
    # Warm that dependency in the same disposable cache before starting the
    # timed provider. This does not run a model or download anything.
    from quam.quantum.sequence_provider import _venv_python_path
    if Path(_venv_python_path()).exists():
        warm = subprocess.run([_venv_python_path(), "-c",
                               "from sequence.topology.node import QKDNode; "
                               "from sequence.qkd.BB84 import pair_bb84_protocols"],
                              capture_output=True, text=True, timeout=90)
        if warm.returncode:
            print(f"SeQUeNCe import warmup failed: {warm.stderr[-300:]}")
    rows = []
    for id, module, fn in CHECKS:
        t = perf_counter()
        try:
            row = fn(quick=quick)
            if row.get("id") != id or row.get("verdict") not in (
                "PASS", "FAIL", "SKIPPED", "reference UNVERIFIED"):
                raise ValueError(f"invalid record returned for {id}: {row.get('id')}, {row.get('verdict')}")
        except Exception as exc:
            row = _failed_row(id, module, exc, perf_counter()-t)
        rows.append(row)
        print(f"{id}: {row['verdict']} ({row['runtime_s']:.3f} s)", flush=True)
    payload = dict(seed=2027, quick=quick, python=os.sys.executable,
                   total_runtime_s=round(perf_counter()-start, 6), checks=rows)
    (out/"verify_table.md").write_text("# Verification table\n\n"
                                         + f"Seed: 2027. Quick: {quick}. Python: {os.sys.executable}.\n\n"
                                         + markdown_table(rows))
    figure_notes = _figures(rows, out)
    for note in figure_notes:
        print(note)
    # Include figure generation in the end-to-end wall time.
    payload["total_runtime_s"] = round(perf_counter()-start, 6)
    (out/"verify_table.json").write_text(json.dumps(payload, indent=2, allow_nan=True, default=str)+"\n")
    if old_mpl is None:
        os.environ.pop("MPLCONFIGDIR", None)
    else:
        os.environ["MPLCONFIGDIR"] = old_mpl
    if mpl_cache:
        shutil.rmtree(mpl_cache, ignore_errors=True)
    return payload


def main(quick=False):
    payload = run(quick=quick)
    n_fail = sum(row["verdict"] == "FAIL" for row in payload["checks"])
    print(f"{len(payload['checks'])} rows, {n_fail} FAIL; reports in {report_dir()}")
    return 1 if n_fail else 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    raise SystemExit(main(quick=args.quick))
