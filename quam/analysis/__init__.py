"""QuAM v2 analysis layer — statistical rigor over the simulator.

Reusable multi-seed batch running + confidence intervals + sensitivity sweeps,
so every result graduates from a single-seed demonstration to a defensible
mean ± CI. Strictly additive: this layer only *calls* the existing
``run_scenario`` / ``run_deployment`` entry points (it never modifies them), so
the regression stays byte-identical.
"""
from __future__ import annotations

from .batch import (
    BatchResult,
    MetricStats,
    aggregate,
    run_batch,
    sweep,
)

__all__ = ["BatchResult", "MetricStats", "aggregate", "run_batch", "sweep"]
