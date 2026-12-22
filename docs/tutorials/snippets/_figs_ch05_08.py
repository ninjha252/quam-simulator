"""Figure functions for chapters 5 to 7, registered in make_figures.py.

Every figure is drawn from fresh runs of the same scenarios the chapter snippets use.
"""

import matplotlib.pyplot as plt

import quam
from quam.threats import ukraine2015

BLUE, ORANGE, RED, GREY, GREEN = "#1f77b4", "#ff7f0e", "#d62728", "#555555", "#2ca02c"


def ch05_key_rate_distance(finish):
    """Secret key rate against fibre length for the ideal and realistic presets."""
    base = quam.Scenario(name="distance", seed=7, horizon_s=4)
    distances = list(range(5, 101, 5))
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    for preset, color in (("ideal", BLUE), ("realistic", ORANGE)):
        rates = [base.with_params(quantum_hardware=preset)
                 .with_quantum("analytic", distance_km=km).run().mean_key_rate_bps
                 for km in distances]
        ax.plot(distances, rates, color=color, marker="o", ms=3.5, label=preset)
    ax.set_yscale("log")
    ax.set_xlabel("fibre length (km)")
    ax.set_ylabel("mean key rate (bit/s, log scale)")
    ax.set_title("Key rate against distance, BB84, analytic backend", fontsize=10)
    ax.legend(frameon=False)
    finish(fig, ax, "ch05_key_rate_distance")


def _ukraine_run(stages):
    base = quam.Scenario(name="ukraine", seed=7, horizon_s=2700, n_microgrids=4).with_comms("ns3")
    scenario = ukraine2015.scenario(base, stages=stages, manual_restore_s=1200.0)
    provider, anchor, _ = ukraine2015.extensions()[0]
    return scenario.with_provider(provider, after=anchor).run().threat_stats["ukraine2015"]


def _extra_shed(stats, reference):
    trace, ref = stats["trace"], reference["trace"]
    return [sum(max(0.0, trace["shed_kw"][m][i] - ref["shed_kw"][m][i]) for m in trace["shed_kw"])
            for i in range(len(trace["t_s"]))]


def ch06_ukraine_timeline(finish):
    """Extra load shed against time for the staged campaign, with stage markers."""
    reference = _ukraine_run(["foothold"])
    hijack = _ukraine_run(["foothold", "hmi_hijack"])
    full = _ukraine_run(list(ukraine2015.STAGES))
    t_min = [t / 60.0 for t in full["trace"]["t_s"]]
    fig, ax = plt.subplots(figsize=(7.2, 3.9))
    ax.plot(t_min, _extra_shed(hijack, reference), color=BLUE, ls="--", lw=1.4,
            label="hijack only")
    ax.plot(t_min, _extra_shed(full, reference), color=ORANGE, lw=1.8, label="all six stages")
    ax.set_ylim(-15, 650)
    marks = {"hmi_hijack": ("first breaker opened", "left", 0.4, 625),
             "wiper": ("wiper, UPS and flood begin", "left", 0.4, 590)}
    for event in full["events"]:
        if event["stage"] in marks:
            text, align, shift, height = marks.pop(event["stage"])
            ax.axvline(event["t_s"] / 60.0, color=GREY, lw=0.8, ls=":")
            ax.text(event["t_s"] / 60.0 + shift, height, text, fontsize=7.5, color=GREY,
                    ha=align, va="top")
    for event in full["events"]:
        if "closed manually" in event["what"]:
            ax.plot([event["t_s"] / 60.0], [0], marker="^", color=RED, ms=7, zorder=5)
    ax.set_xlabel("time (minutes)")
    ax.set_ylabel("extra load shed (kW)")
    ax.set_title("Ukraine 2015 style campaign (red triangles: manual breaker closures)",
                 fontsize=9)
    ax.legend(frameon=False, loc="upper right", fontsize=8)
    finish(fig, ax, "ch06_ukraine_timeline")


def ch07_defense_variants(finish):
    """Grouped bars of EENS and false-allow rate for the four chapter 7 variants."""
    base = (quam.Scenario(name="forgery", seed=7, horizon_s=8, n_microgrids=3)
            .with_power("solver")
            .with_attack("spoof", controller="mg1", victim="mg2", start_s=1, rate_per_s=1,
                         key_compromise="all_long_term", forced_shed_frac=0.3))
    variants = {
        "undefended": base,
        "pqc": base.with_defense("pqc"),
        "qds": base.with_defense("qds"),
        "augmented": (base.with_defense("sl4", allowed_sources=["mg1"])
                      .with_defense("qds").with_defense("qma")),
    }
    results = {k: v.run() for k, v in variants.items()}
    labels = list(results)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.4, 3.5))
    colors = [GREY, ORANGE, BLUE, GREEN]
    a1.bar(labels, [results[k].eens_kwh for k in labels], color=colors)
    a1.set_ylabel("EENS (kWh)")
    a2.bar(labels, [results[k].false_allow_rate for k in labels], color=colors)
    a2.set_ylabel("false-allow rate")
    a2.set_ylim(0, 1.05)
    for ax in (a1, a2):
        ax.tick_params(axis="x", labelrotation=25, labelsize=8)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
    fig.suptitle("Forged command with every long-term key stolen", fontsize=10)
    finish(fig, a2, "ch07_defense_variants")


def ch08_sensor_dropout(finish):
    """EENS and control quality against the dropout rate of the chapter 8 custom attack."""
    from quam import Provider

    class SensorDropout(Provider):
        name = "sensor_dropout"

        def setup(self, scenario, rng):
            self.cfg = (getattr(scenario, "params", {}) or {}).get("sensor_dropout") or {}
            self.rng = rng

        def step(self, world):
            rate = float(self.cfg.get("rate", 0.1))
            for link in list(world.comms.control_quality):
                if self.rng.random() < rate:
                    world.comms.control_quality[link] = 0.0

    quam.register_attack(quam.ComponentSpec(
        name="sensor_dropout", kind="attack", params_key="sensor_dropout",
        summary="Intermittent telemetry dropout on control links.",
        options=(quam.Option("rate", 0.1, "per-link dropout probability per tick"),)))
    quam.register_provider("sensor_dropout", SensorDropout, after="comms")

    base = quam.Scenario(name="dropout", seed=7, horizon_s=8, n_microgrids=3)
    rates = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6]
    eens, quality = [], []
    for rate in rates:
        scenario = base if rate == 0.0 else (base.with_attack("sensor_dropout", rate=rate)
                                             .with_provider("sensor_dropout"))
        result = scenario.run()
        eens.append(result.eens_kwh)
        quality.append(result.mean_control_quality)
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    ax.plot(rates, eens, color=ORANGE, marker="o", ms=4, label="EENS (kWh, left)")
    ax.set_xlabel("dropout rate per link per tick")
    ax.set_ylabel("EENS (kWh)")
    ax2 = ax.twinx()
    ax2.plot(rates, quality, color=BLUE, marker="s", ms=4, label="control quality (right)")
    ax2.set_ylabel("mean control quality")
    ax.set_title("Custom attack from chapter 8", fontsize=10)
    lines = ax.get_lines() + ax2.get_lines()
    ax.legend(lines, [l.get_label() for l in lines], frameon=False, loc="center right", fontsize=8)
    finish(fig, ax, "ch08_sensor_dropout")
