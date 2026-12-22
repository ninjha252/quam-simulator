"""Render an :class:`~quam.paper.experiments.ExperimentResult` to a figure.

Kept deliberately small and declarative: each experiment describes its plot as data
(``{"kind": "grouped_bar", "series": [...]}``) rather than carrying plotting code, so
the experiments stay readable as *experiments* and the house style lives in one place.

matplotlib is an optional dependency (``pip install quam-microgrid[viz]``); without it
:func:`render` returns ``None`` and the tables and findings are still produced.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

__all__ = ["render", "available"]

# A colourblind-safe qualitative sequence (Okabe-Ito), used consistently across every
# figure so a series means the same thing from one plot to the next.
_PALETTE = ["#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00", "#56B4E9"]


def available() -> bool:
    try:
        import matplotlib  # noqa: F401
    except ImportError:
        return False
    return True


def _short(label: str, width: int = 26) -> str:
    label = str(label)
    return label if len(label) <= width else label[: width - 1] + "…"


def render(result: Any, path: Optional[str] = None, *, dpi: int = 200) -> Optional[str]:
    """Render ``result``'s declared plot; return the path written, or ``None``."""
    spec: Optional[Dict[str, Any]] = getattr(result, "plot", None)
    if not spec or not result.rows:
        return None
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return None

    kind = spec.get("kind", "grouped_bar")
    series: Sequence[str] = spec.get("series", [])
    rotate = float(spec.get("rotate", 0))
    fig, ax = plt.subplots(figsize=(7.2, 3.9))

    if kind == "line":
        x_key = spec["x"]
        xs = [row[x_key] for row in result.rows]
        # Legend handles are gathered across BOTH axes so a twin-axis plot gets a
        # single combined legend rather than one per axis.
        handles: List[Any] = []
        # ``steps`` draws a step function: right for per-tick counters that jump at an
        # event, where a straight line would imply a partial value between ticks.
        # ``dashes`` gives later series distinct dash patterns so overlapping lines
        # stay visible.
        draw = "steps-post" if spec.get("steps") else "default"
        dash_cycle = [(None, None), (6, 2), (2, 2), (8, 2, 2, 2)]
        for i, name in enumerate(series):
            (ln,) = ax.plot(xs, [row.get(name, 0) for row in result.rows],
                            label=name, color=_PALETTE[i % len(_PALETTE)],
                            linewidth=1.8, marker="o", markersize=3, drawstyle=draw)
            if spec.get("dashes") and dash_cycle[i % len(dash_cycle)][0] is not None:
                ln.set_dashes(dash_cycle[i % len(dash_cycle)])
            handles.append(ln)
        ax.set_xlabel(x_key)
        if spec.get("logy"):
            ax.set_yscale("log")
        # A second family of series on their own right-hand axis — for plotting two
        # quantities with different units/scales against the same x (e.g. key rate
        # AND QBER vs distance). Dashed + square markers so the twin family reads as
        # distinct from the left-axis (solid, round) family even in greyscale.
        twin_series: Sequence[str] = spec.get("twin_series", []) or []
        if twin_series:
            twin = ax.twinx()
            for j, name in enumerate(twin_series):
                (ln,) = twin.plot(xs, [row.get(name, 0) for row in result.rows],
                                  label=name, linestyle="--", marker="s", markersize=3,
                                  color=_PALETTE[(len(series) + j) % len(_PALETTE)],
                                  linewidth=1.6)
                handles.append(ln)
            twin.set_ylabel(spec.get("twin_ylabel", ""), fontsize=9)
            twin.tick_params(axis="y", labelsize=8)
            twin.spines["top"].set_visible(False)
        for hl in spec.get("hlines", []) or []:
            ax.axhline(float(hl["y"]), color="0.5", linestyle=":", linewidth=1.0)
            ax.annotate(hl.get("label", ""), xy=(xs[-1], float(hl["y"])),
                        xytext=(-2, 2), textcoords="offset points", fontsize=7,
                        color="0.4", ha="right")
        if spec.get("vline") is not None:
            ax.axvline(float(spec["vline"]), color="0.35", linestyle="--", linewidth=1.1)
            ax.annotate(spec.get("vline_label", ""), xy=(float(spec["vline"]), ax.get_ylim()[1]),
                        xytext=(4, -10), textcoords="offset points", fontsize=8, color="0.3")
        ax.legend(handles, [h.get_label() for h in handles], frameon=False, fontsize=8,
                  loc="best")
    else:
        cat_key = spec.get("category", result.columns()[0])
        labels = [_short(row.get(cat_key, "")) for row in result.rows]
        n = max(1, len(series))
        width = 0.8 / n
        positions = list(range(len(labels)))
        for i, name in enumerate(series):
            offsets = [p + (i - (n - 1) / 2) * width for p in positions]
            values = [float(row.get(name, 0) or 0) for row in result.rows]
            ax.bar(offsets, values, width=width, label=name,
                   color=_PALETTE[i % len(_PALETTE)], edgecolor="white", linewidth=0.5)
            if n == 1:
                # A zero bar is invisible, and in these figures zero is often the
                # headline (a fully mitigated attack) -- label it so it reads as a
                # measurement rather than as missing data.
                span = (max(values) - min(values)) or 1.0
                for x, v in zip(offsets, values):
                    ax.annotate(f"{v:g}", xy=(x, v), xytext=(0, 3), fontsize=7.5,
                                textcoords="offset points", ha="center", color="0.25")
                if not spec.get("ylim"):
                    ax.set_ylim(top=max(values) + 0.12 * span)
        ax.set_xticks(positions)
        ax.set_xticklabels(labels, rotation=rotate,
                           ha="right" if rotate else "center", fontsize=8)
        if spec.get("baseline") is not None:
            ax.axhline(float(spec["baseline"]), color="0.35", linestyle="--", linewidth=1.0)
        # A quantity with a meaningful non-zero operating point (frequency, voltage) must
        # not be drawn from zero -- it compresses the whole result into the top few pixels.
        if spec.get("ylim"):
            lo, hi = spec["ylim"]
            ax.set_ylim(float(lo), float(hi))
        if spec.get("hline") is not None:
            ax.axhline(float(spec["hline"]), color="#D55E00", linestyle=":", linewidth=1.3)
            ax.annotate(spec.get("hline_label", ""), xy=(ax.get_xlim()[0], float(spec["hline"])),
                        xytext=(4, 3), textcoords="offset points", fontsize=7.5, color="#D55E00")
        if n > 1:
            ax.legend(frameon=False, fontsize=8)
        if kind == "bar_twin" and spec.get("twin"):
            twin = ax.twinx()
            twin.plot(positions, [float(row.get(spec["twin"], 0) or 0) for row in result.rows],
                      color="0.25", marker="o", markersize=4, linewidth=1.4,
                      label=spec["twin"])
            twin.set_ylabel(spec["twin"], fontsize=9, color="0.25")
            twin.tick_params(axis="y", labelsize=8, colors="0.25")

    ax.set_ylabel(spec.get("ylabel", ""), fontsize=9)
    ax.set_title(f"{result.key}. {result.title}", fontsize=10, loc="left")
    ax.tick_params(labelsize=8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(kind == "bar_twin" or bool(spec.get("twin_series")))
    ax.grid(axis="y", linewidth=0.4, alpha=0.35)
    ax.set_axisbelow(True)
    fig.tight_layout()

    out = path or f"{result.key}.png"
    fig.savefig(out, dpi=dpi)
    plt.close(fig)
    return out
