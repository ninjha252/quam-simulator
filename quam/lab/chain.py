"""``run_chain`` — the minimal co-simulation harness.

The full QuAM chain is thirty providers deep because it has to be: the paper's
results depend on comms feeding control, attacks perturbing all layers, and the
power solve closing the loop. But most *questions* are smaller than that. If you
want to know how one provider behaves, or to test a provider you just wrote,
running the whole chain buries the answer in coupling.

``run_chain`` is the orchestrator with nothing else attached::

    from quam.core.interfaces import Provider
    from quam.lab import run_chain

    class Ramp(Provider):
        name = "ramp"
        def setup(self, scenario, rng): self.k = 0
        def step(self, world):
            self.k += 1
            world.grid.frequency_hz = 60.0 - 0.01 * self.k

    world, trace = run_chain([Ramp()], horizon_s=10.0,
                             record=lambda w: w.grid.frequency_hz)
    print(trace)      # [59.99, 59.98, ...]

Same contract as production: providers are set up with a seeded per-provider RNG
and stepped at fixed sync barriers, so a chain that works here works unchanged in
a full scenario.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from quam.core.config import ScenarioConfig
from quam.core.interfaces import Provider, WorldState
from quam.core.orchestrator import Orchestrator

__all__ = ["run_chain"]


def run_chain(
    providers: Sequence[Provider],
    *,
    horizon_s: float = 60.0,
    step_s: float = 1.0,
    seed: int = 7,
    record: Optional[Callable[[WorldState], Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    **fields: Any,
) -> Tuple[WorldState, List[Any]]:
    """Run an arbitrary provider chain and return ``(final_world, trace)``.

    ``record`` is called once per tick with the live :class:`WorldState`; whatever
    it returns is appended to ``trace``. It must copy anything it wants to keep —
    the WorldState is mutated in place, so storing the object itself gives you N
    references to the final state.

    ``params`` and ``**fields`` populate the :class:`~quam.core.config.ScenarioConfig`
    the providers see, so a provider that reads ``scenario.params[...]`` behaves
    the same here as in a full run.
    """
    if not step_s > 0:
        raise ValueError("step_s must be positive")
    cfg = ScenarioConfig.from_dict({
        "name": fields.pop("name", "lab"),
        "seed": seed, "horizon_s": horizon_s, "step_s": step_s,
        "params": dict(params or {}),
        **fields,
    })
    trace: List[Any] = []
    on_step = (lambda w: trace.append(record(w))) if record is not None else None
    world = Orchestrator(cfg, list(providers), on_step=on_step).run()
    return world, trace
