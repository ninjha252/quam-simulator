"""Self-test for the analytic comms provider.

Run:  cd quam_v2 && python3 -m quam.comms._selftest

Builds a 3-node WorldState, runs the provider for ~10 steps both without and
with seeded quantum QBER, and asserts:
  * control_quality is populated for every node and within [0, 1];
  * per-link latencies are sane (> 0);
  * higher QBER yields lower control_quality for the affected node.
"""
from __future__ import annotations

from quam.core import ScenarioConfig, SimClock, WorldState, derive_rng
from quam.comms import AnalyticCommsProvider, link_key


def _make_world(step_s: float = 1.0) -> WorldState:
    return WorldState(clock=SimClock(t_s=0.0, step_s=step_s))


def _run(coordination: str, n: int, qber: float | None, steps: int = 10) -> WorldState:
    scenario = ScenarioConfig(
        name="comms_selftest", seed=7, horizon_s=steps, step_s=1.0,
        n_microgrids=n, coordination=coordination,
    )
    provider = AnalyticCommsProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))

    world = _make_world(scenario.step_s)
    # Optionally seed quantum QBER on every comms link so the coupling engages.
    if qber is not None:
        for u, v in provider.topology.edges:
            world.quantum.link_qber[link_key(u, v)] = qber

    for i in range(steps):
        world.clock.t_s = i * scenario.step_s
        provider.step(world)
    return world


def main() -> None:
    n = 3

    # --- baseline: no quantum coupling -----------------------------------
    for coord in ("centralized", "decentralized", "consensus"):
        world = _run(coord, n, qber=None)
        nodes = [f"mg{i}" for i in range(n)]

        # control_quality populated for ALL nodes, within [0, 1]
        assert set(world.comms.control_quality.keys()) >= set(nodes), (
            coord, world.comms.control_quality
        )
        for node in nodes:
            cq = world.comms.control_quality[node]
            assert 0.0 <= cq <= 1.0, (coord, node, cq)

        # latencies sane (> 0) and loss in [0, 1)
        assert world.comms.link_latency_ms, (coord, "no links")
        for lk, lat in world.comms.link_latency_ms.items():
            assert lat > 0.0, (coord, lk, lat)
        for lk, loss in world.comms.link_loss.items():
            assert 0.0 <= loss < 1.0, (coord, lk, loss)

        print(
            f"[{coord:13s}] links={len(world.comms.link_latency_ms)} "
            f"cq={ {k: round(v, 3) for k, v in world.comms.control_quality.items()} } "
            f"lat_ms={ {k: round(v, 1) for k, v in world.comms.link_latency_ms.items()} }"
        )

    # --- quantum coupling: higher QBER => lower control_quality ----------
    # Use centralized so mg1/mg2 each depend on a single securing link to mg0.
    low = _run("centralized", n, qber=0.01)   # at baseline -> minimal penalty
    high = _run("centralized", n, qber=0.20)  # high QBER -> strong penalty

    target = "mg1"  # a managed (non-controller) node
    cq_low = low.comms.control_quality[target]
    cq_high = high.comms.control_quality[target]
    print(f"[coupling     ] {target}: cq(qber=0.01)={cq_low:.3f}  cq(qber=0.20)={cq_high:.3f}")
    assert cq_high < cq_low, (
        f"expected higher QBER to lower control_quality: low={cq_low} high={cq_high}"
    )

    # Average control quality across all nodes should also be monotone.
    avg_low = sum(low.comms.control_quality.values()) / n
    avg_high = sum(high.comms.control_quality.values()) / n
    assert avg_high < avg_low, (avg_low, avg_high)

    print("COMMS SELFTEST OK")


if __name__ == "__main__":
    main()
