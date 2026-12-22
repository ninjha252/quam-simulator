"""Time-stepped co-simulation orchestrator (in-process, single-workstation).

Advances all providers to fixed sync barriers, exchanging boundary values via a
shared :class:`WorldState`. This is the HELICS pattern in-process; it can
graduate to real HELICS only if scale demands it.
"""
from __future__ import annotations

from typing import Callable, Iterable, List, Optional

from .config import ScenarioConfig
from .interfaces import Provider, SimClock, WorldState
from .rng import derive_rng


class Orchestrator:
    """Drives a list of providers across ``scenario.n_steps`` sync barriers."""

    def __init__(
        self,
        scenario: ScenarioConfig,
        providers: Iterable[Provider],
        on_step: Optional[Callable[[WorldState], None]] = None,
    ) -> None:
        self.scenario = scenario
        self.providers: List[Provider] = list(providers)
        self.on_step = on_step
        self.world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))

    def setup(self) -> None:
        for p in self.providers:
            p.setup(self.scenario, derive_rng(self.scenario.seed, p.name))

    def run(self) -> WorldState:
        self.setup()
        for i in range(self.scenario.n_steps):
            self.world.clock.t_s = i * self.scenario.step_s
            for p in self.providers:
                p.step(self.world)
            if self.on_step is not None:
                self.on_step(self.world)
        for p in self.providers:
            p.teardown()
        return self.world
