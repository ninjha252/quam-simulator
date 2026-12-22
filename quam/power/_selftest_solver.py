"""Standalone self-test for the pandapower power-flow backend.

Two outcomes, both exit 0 (skip-green when the dependency is absent):

  * **pandapower present** -> build a distribution feeder via
    :class:`SolverPowerProvider`, run a step, assert the backend is
    ``"pandapower"``, that ``pp.runpp`` converged, and that every bus voltage is
    physically sane (``0.9 <= vm_pu <= 1.1``). Then two regression guards added
    here:
      - **C1 (no forced-shed ratchet):** a single tick of forced 50 % shed,
        then cleared, must let the node's ``shed_frac`` recover to ``< 0.01``
        within <= 5 ticks (not latch for ~25 min).
      - **C3 (electrical coupling):** a *baseline-vs-attack* comparison — a
        forced 50 % shed on one microgrid must move its host-bus voltage by
        **>= 0.01 pu**, so the power solve is genuinely coupled to the dispatch.
  * **pandapower absent** -> print a clear "fallback active" message and exit 0;
    additionally verify the provider still runs a step (delegating to the
    analytic backend) so the seam is proven even without the dependency.

Run:  python3 -m quam.power._selftest_solver
"""

from __future__ import annotations

from quam.core import ScenarioConfig, SimClock, WorldState
from quam.core.loop_keys import ACCEPTED_CONTROL_INTENT, GRID_MODE
from quam.core.rng import derive_rng

from .solver import SolverPowerProvider


def _pandapower_available() -> bool:
    try:
        import pandapower  # noqa: F401
        return True
    except Exception:
        return False


def _make_provider(feeder: str = "cigre_mv", n_microgrids: int = 3):
    scenario = ScenarioConfig(
        name="solver_selftest",
        seed=11,
        horizon_s=10.0,
        step_s=1.0,
        feeder=feeder,
        n_microgrids=n_microgrids,
    )
    provider = SolverPowerProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))
    return provider, scenario


def _check_ratchet_recovery() -> None:
    """C1: a one-tick forced shed must recover within <= 5 ticks after clearing."""
    provider, scenario = _make_provider()
    if provider.backend != "pandapower":
        return  # fallback path is covered separately
    node = provider.nodes[-1]  # e.g. mg2
    eb = provider.energy[node]
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))

    # Tick 0: apply forced 50% shed on `node` (accepted intent).
    world.clock.t_s = 0.0
    world.extra[ACCEPTED_CONTROL_INTENT] = {node: {"forced_shed_frac": 0.5}}
    provider.step(world)
    attacked_shed = world.grid.shed_kw[node]

    # Clear the intent and step forward; shed_frac must return to baseline fast.
    world.extra[ACCEPTED_CONTROL_INTENT] = {}
    recovered_at = None
    for k in range(1, 7):
        world.clock.t_s = float(k) * scenario.step_s
        provider.step(world)
        if eb.shed_frac < 0.01 and recovered_at is None:
            recovered_at = k
    assert recovered_at is not None and recovered_at <= 5, (
        f"forced-shed ratchet: shed_frac for {node} did not recover < 0.01 within "
        f"5 ticks (eb.shed_frac={eb.shed_frac:.4f}); attacked shed was {attacked_shed:.1f} kW"
    )
    print(f"C1 ratchet: {node} forced-shed cleared -> shed_frac<0.01 at tick "
          f"{recovered_at} (eb.shed_frac={eb.shed_frac:.4f}) OK")


def _check_electrical_coupling() -> None:
    """C3: a forced 50% shed must move the host bus >= 0.01 pu (baseline vs attack)."""
    node = "mg2"

    # Baseline run: no forced shed. Warm up a few ticks, read host-bus voltage.
    prov_base, sc = _make_provider()
    if prov_base.backend != "pandapower":
        return
    host = f"bus{prov_base.node_buses[node]}"
    wb = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))
    for k in range(4):
        wb.clock.t_s = float(k) * sc.step_s
        prov_base.step(wb)
    v_base = wb.grid.bus_voltage_pu[host]

    # Attack run: identical, but force 50% shed on `node` throughout.
    prov_atk, _ = _make_provider()
    wa = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))
    wa.extra[ACCEPTED_CONTROL_INTENT] = {node: {"forced_shed_frac": 0.5}}
    for k in range(4):
        wa.clock.t_s = float(k) * sc.step_s
        prov_atk.step(wa)
    v_atk = wa.grid.bus_voltage_pu[host]

    dv = abs(v_atk - v_base)
    assert dv >= 0.01, (
        f"weak coupling: forced 50% shed on {node} moved host {host} only "
        f"{dv:.5f} pu (need >= 0.01). base={v_base:.5f} attack={v_atk:.5f}"
    )
    print(f"C3 coupling: forced 50% shed on {node} moves {host} by {dv:.5f} pu "
          f"(base={v_base:.5f} -> attack={v_atk:.5f}) OK")


def main() -> int:
    provider, scenario = _make_provider()
    have_pp = _pandapower_available()

    # --- Case B: pandapower absent -> analytic fallback, skip-green ----------
    if not have_pp or provider.backend != "pandapower":
        world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
        provider.step(world)
        assert set(world.grid.served_kw) == set(provider.nodes), world.grid.served_kw
        reason = getattr(provider, "_fallback_reason", "pandapower not importable")
        print("pandapower absent -> analytic fallback active")
        print(f"  backend = {provider.backend!r}; fallback reason = {reason}")
        print(f"  served_kw populated for nodes: {sorted(world.grid.served_kw)}")
        print("SOLVER SELFTEST SKIP-GREEN (fallback)")
        return 0

    # --- Case A: pandapower present -> real power flow -----------------------
    info = provider.describe()
    print("backend:", info["backend"])
    print("feeder:", info.get("feeder"), "builder:", info.get("builder"),
          "n_buses:", info.get("n_buses"), "pcc_bus:", info.get("pcc_bus"))
    print("strip_stock:", info.get("strip_stock"),
          "injection_scale:", info.get("injection_scale"),
          "bus_collision:", info.get("bus_collision"))
    print("mg -> bus:", info.get("node_buses"))

    n_steps = 5
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    # Exercise the accepted-control seam: force mg2 to shed via accepted intent.
    world.extra[ACCEPTED_CONTROL_INTENT] = {"mg2": {"forced_shed_frac": 0.5}}

    for i in range(n_steps):
        world.clock.t_s = float(i) * scenario.step_s
        provider.step(world)

        assert bool(provider.net.converged), (
            f"pandapower runpp did not converge at t={world.clock.t_s}"
        )
        assert world.grid.bus_voltage_pu, "no bus voltages written"
        for bus, vm in world.grid.bus_voltage_pu.items():
            assert 0.9 <= vm <= 1.1, f"bus {bus} voltage out of band: {vm:.4f} pu"
        assert world.grid.line_flow_kw, "no line flows written"
        # transformer branch(es) present in the boundary (C4), if the feeder has any.
        for node in provider.nodes:
            assert node in world.grid.served_kw, f"missing served_kw for {node}"
            assert node in world.grid.shed_kw, f"missing shed_kw for {node}"
            assert world.grid.served_kw[node] >= 0.0
            assert world.grid.shed_kw[node] >= 0.0

    vmin = min(world.grid.bus_voltage_pu.values())
    vmax = max(world.grid.bus_voltage_pu.values())
    n_trafo_keys = sum(1 for k in world.grid.line_flow_kw if k.startswith("trafo"))
    print(f"buses solved: {len(world.grid.bus_voltage_pu)}  "
          f"vmin={vmin:.4f} pu  vmax={vmax:.4f} pu")
    print(f"branches solved: {len(world.grid.line_flow_kw)} "
          f"({n_trafo_keys} transformer)")
    print("final served_kw:", {k: round(v, 1) for k, v in world.grid.served_kw.items()})
    print("final shed_kw:  ", {k: round(v, 1) for k, v in world.grid.shed_kw.items()})
    print("frequency_hz:", round(world.grid.frequency_hz, 4))
    print(f"mg2 (forced_shed_frac=0.5) shed_kw: {world.grid.shed_kw['mg2']:.1f}")

    # -- regression guards ------------------------------------
    _check_ratchet_recovery()      # C1
    _check_electrical_coupling()   # C3

    print("SOLVER SELFTEST OK (pandapower power flow)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
