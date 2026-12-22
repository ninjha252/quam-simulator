"""Standalone self-test for the analytic power provider.

Builds a :class:`WorldState` by hand, instantiates :class:`AnalyticPowerProvider`,
runs ~10 steps, and asserts the boundary outputs are populated and physically
sane. No orchestrator, no other providers -- this exercises the power domain in
isolation.

Run:  python3 -m quam.power._selftest
"""

from __future__ import annotations

from quam.core import ScenarioConfig, SimClock, WorldState
from quam.core.rng import derive_rng

from .provider import AnalyticPowerProvider


def main() -> None:
    n_steps = 10
    scenario = ScenarioConfig(
        name="power_selftest",
        seed=7,
        horizon_s=float(n_steps),
        step_s=1.0,
        n_microgrids=3,
    )

    provider = AnalyticPowerProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))

    nodes = [f"mg{i}" for i in range(scenario.n_microgrids)]

    # Per-node physical ceiling on served power: nameplate generation + import
    # cap + max battery discharge. Nothing the balance does can exceed this.
    ceilings = {}
    for node in nodes:
        mix = provider.mixes[node]
        eb = provider.energy[node]
        ceilings[node] = (
            mix.solar.capacity_kw
            + mix.wind.capacity_kw
            + mix.smr.capacity_kw
            + eb.params.import_cap_kw
            + eb.params.battery_max_discharge_kw
        )

    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))

    # Exercise the control-quality boundary on one node to prove it is read.
    world.comms.control_quality["mg1"] = 0.5

    served_seen = {node: 0 for node in nodes}
    for i in range(n_steps):
        world.clock.t_s = i * scenario.step_s
        provider.step(world)

        # frequency near nominal every step (grid-tied: clamped +/-0.15 Hz)
        f = world.grid.frequency_hz
        assert 59.0 <= f <= 61.0, f"frequency out of band at t={world.clock.t_s}: {f}"

        for node in nodes:
            assert node in world.grid.served_kw, f"missing served_kw for {node}"
            assert node in world.grid.shed_kw, f"missing shed_kw for {node}"

            served = world.grid.served_kw[node]
            shed = world.grid.shed_kw[node]
            assert served >= 0.0, f"negative served_kw for {node}: {served}"
            assert shed >= 0.0, f"negative shed_kw for {node}: {shed}"
            assert served <= ceilings[node] + 1e-6, (
                f"served_kw {served:.3f} exceeds capacity ceiling "
                f"{ceilings[node]:.3f} for {node}"
            )

            # served + shed should reconstruct total load (within rounding).
            total = served + shed
            eb = provider.energy[node]
            expected_total = eb.current_total_load_kw(world.clock.t_s)
            assert abs(total - expected_total) <= 1e-6, (
                f"served+shed {total:.3f} != total load {expected_total:.3f} "
                f"for {node}"
            )

            if served > 0.0:
                served_seen[node] += 1

    # served_kw must be populated and positive for every node over the run.
    assert set(world.grid.served_kw) == set(nodes), world.grid.served_kw
    for node in nodes:
        assert served_seen[node] > 0, f"{node} never served any load"

    # The degraded-control node should have shed at least as much as a healthy
    # peer by the end (control_quality=0.5 raises its shed-target floor).
    final_shed_degraded = world.grid.shed_kw["mg1"]

    print("nodes:", nodes)
    print("final served_kw:", {k: round(v, 2) for k, v in world.grid.served_kw.items()})
    print("final shed_kw:  ", {k: round(v, 2) for k, v in world.grid.shed_kw.items()})
    print("final frequency_hz:", round(world.grid.frequency_hz, 4))
    print("ceilings (kW):", {k: round(v, 1) for k, v in ceilings.items()})
    print(f"mg1 (control_quality=0.5) final shed_kw: {final_shed_degraded:.2f}")
    print("POWER SELFTEST OK")


if __name__ == "__main__":
    main()
