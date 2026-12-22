"""Smoke test: run the co-sim loop with stub providers end-to-end.

Proves the orchestrator advances a shared clock and exchanges boundary state
across three domains. No physics yet — that arrives with the real providers in
Stages 1 (power), 2 (comms), 4 (quantum).

Run:  python -m quam.examples.smoke
"""
from __future__ import annotations

from quam.core import (
    ScenarioConfig,
    Orchestrator,
    PowerProvider,
    CommsProvider,
    QuantumLinkProvider,
    WorldState,
)


class StubQuantum(QuantumLinkProvider):
    """Placeholder link layer — fixed QBER/key-rate until the SeQUeNCe substrate."""

    def setup(self, scenario, rng):
        self.rng = rng
        self.links = [f"mg{i}-mg{i + 1}" for i in range(scenario.n_microgrids - 1)]

    def step(self, world: WorldState):
        for link in self.links:
            world.quantum.link_qber[link] = 0.01 + 0.005 * self.rng.random()
            world.quantum.link_key_rate_bps[link] = 1000.0
            world.quantum.link_fidelity[link] = 0.98


class StubComms(CommsProvider):
    """Placeholder comms — control quality degrades with the securing link's QBER."""

    def setup(self, scenario, rng):
        self.rng = rng

    def step(self, world: WorldState):
        for link, qber in world.quantum.link_qber.items():
            world.comms.link_latency_ms[link] = 5.0
            world.comms.control_quality[link] = max(0.0, 1.0 - qber)


class StubPower(PowerProvider):
    """Placeholder plant — flat served load until the real solver."""

    def setup(self, scenario, rng):
        self.n = scenario.n_microgrids

    def step(self, world: WorldState):
        world.grid.frequency_hz = 60.0
        for i in range(self.n):
            world.grid.served_kw[f"mg{i}"] = 100.0


def main() -> None:
    scenario = ScenarioConfig(name="smoke", seed=7, horizon_s=5, step_s=1, n_microgrids=3)
    ticks: list = []
    orch = Orchestrator(
        scenario,
        [StubQuantum(), StubComms(), StubPower()],
        on_step=lambda w: ticks.append(w.clock.t_s),
    )
    world = orch.run()

    print("ticks:", ticks)
    print("final link QBER:", {k: round(v, 4) for k, v in world.quantum.link_qber.items()})
    print("control quality:", {k: round(v, 4) for k, v in world.comms.control_quality.items()})
    print("served kW:", world.grid.served_kw)

    assert ticks == [0, 1, 2, 3, 4], ticks
    assert world.quantum.link_qber and world.grid.served_kw
    assert all(0.0 <= q <= 1.0 for q in world.comms.control_quality.values())
    print("SMOKE OK")


if __name__ == "__main__":
    main()
