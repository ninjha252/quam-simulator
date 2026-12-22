"""Generate the tutorial figures from real runs.

Usage (from the repository root, with PYTHONPATH set to the repository root)::

    python docs/tutorials/snippets/make_figures.py            # every figure
    python docs/tutorials/snippets/make_figures.py ch03_load_sweep

To add a figure, write one function that saves a PNG under ``OUT`` and register
it in ``FIGURES`` under the file's stem. This script is not part of the test suite.
"""

import os
import sys
from pathlib import Path

os.environ.pop("QUAM_QKD_HARDWARE", None)

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]  # the repository root
sys.path.insert(0, str(ROOT))
OUT = ROOT / "docs" / "_static" / "tutorials"
DPI = 150

import quam  # noqa: E402
from quam.core.interfaces import Provider  # noqa: E402
from quam.core.loop_keys import COMMS_STATS, NS3_STATS  # noqa: E402

BLUE, ORANGE, RED, GREY = "#1f77b4", "#ff7f0e", "#d62728", "#555555"


def _finish(fig, ax, name):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    OUT.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(OUT / f"{name}.png", dpi=DPI)
    plt.close(fig)
    print(f"wrote {OUT / (name + '.png')}")


def ch03_load_sweep():
    """Mean served and unserved power against demand, from the chapter 3 sweep."""
    demand, served, shed, critical_eens = [], [], [], []
    for base in range(100, 801, 50):
        result = quam.Scenario(seed=7, horizon_s=6).with_power(
            "analytic", n_microgrids=3, base_load_kw=base, critical_load_kw=0.3 * base).run()
        demand.append(result["mean_served_kw"] + result["mean_shed_kw"])
        served.append(result["mean_served_kw"])
        shed.append(result["mean_shed_kw"])
        critical_eens.append(result.eens_critical_kwh)
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    ax.plot(demand, served, color=BLUE, marker="o", ms=4, label="served")
    ax.plot(demand, shed, color=ORANGE, marker="o", ms=4, label="not served (shed)")
    ax.plot(demand, demand, color=GREY, ls=":", lw=1, label="demand")
    first = next((d for d, c in zip(demand, critical_eens) if c > 0), None)
    if first is not None:
        ax.axvline(first, color=RED, ls="--", lw=1)
        ax.annotate("critical load\nfirst shed", (first, max(served) * 0.45),
                    xytext=(-8, 0), textcoords="offset points", ha="right", color=RED, fontsize=9)
    ax.set_xlabel("Total demand (kW)")
    ax.set_ylabel("Mean power over the run (kW)")
    ax.legend(frameon=False)
    _finish(fig, ax, "ch03_load_sweep")


def ch04_flood_trace():
    """Peak queue delay and cumulative congestion drops per tick under a flood."""

    class Trace(Provider):
        name = "trace"

        def setup(self, scenario, rng):
            self.rows = []

        def step(self, world):
            stats = world.extra[COMMS_STATS]
            self.rows.append((world.clock.t_s, stats["dropped_loss"], stats["dropped_congestion"],
                              world.extra[NS3_STATS]["peak_queue_delay_ms"]))

    trace = Trace()
    (quam.Scenario(seed=7, horizon_s=6, n_microgrids=3).with_comms("ns3")
     .with_attack("protocol_flood", start_s=2, msgs_per_pair=20)
     .with_provider(trace, after="comms").run())
    t = [r[0] for r in trace.rows]
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    ax.plot(t, [r[2] for r in trace.rows], color=ORANGE, marker="o", ms=4,
            label="congestion drops (cumulative messages)")
    ax.plot(t, [r[1] for r in trace.rows], color=BLUE, marker="o", ms=4,
            label="random link loss (cumulative messages)")
    ax.set_xlabel("Simulated time (s)")
    ax.set_ylabel("Messages dropped")
    ax2 = ax.twinx()
    ax2.plot(t, [r[3] for r in trace.rows], color=RED, ls="--", marker="s", ms=4,
             label="peak queue delay (ms)")
    ax2.set_ylabel("Peak queue delay (ms)")
    ax2.spines["top"].set_visible(False)
    lines = ax.get_legend_handles_labels()
    lines2 = ax2.get_legend_handles_labels()
    ax.legend(lines[0] + lines2[0], lines[1] + lines2[1], frameon=False, loc="upper left", fontsize=8)
    _finish(fig, ax, "ch04_flood_trace")


from _figs_ch05_08 import (  # noqa: E402
    ch05_key_rate_distance, ch06_ukraine_timeline, ch07_defense_variants,
    ch08_sensor_dropout)

FIGURES = {
    "ch05_key_rate_distance": lambda: ch05_key_rate_distance(_finish),
    "ch06_ukraine_timeline": lambda: ch06_ukraine_timeline(_finish),
    "ch07_defense_variants": lambda: ch07_defense_variants(_finish),
    "ch08_sensor_dropout": lambda: ch08_sensor_dropout(_finish),
    "ch03_load_sweep": ch03_load_sweep,
    "ch04_flood_trace": ch04_flood_trace,
}


if __name__ == "__main__":
    wanted = sys.argv[1:] or list(FIGURES)
    unknown = [w for w in wanted if w not in FIGURES]
    if unknown:
        sys.exit(f"unknown figure(s) {unknown}; choose from {sorted(FIGURES)}")
    for name in wanted:
        FIGURES[name]()
