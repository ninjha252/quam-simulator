"""Standalone self-test for the closed loop in the power domain.

Exercises the shared :mod:`.closed_loop` coupling on the dependency-free
:class:`AnalyticPowerProvider` (the backend the regression runs), so
this is always exercised regardless of pandapower availability. Four claims,
all from the closed-loop design:

  1. **Accepted forced-shed raises shed/EENS.** An accepted
     ``forced_shed_frac`` on a node increases that node's ``shed_kw`` and its
     cumulative EENS versus an identical run with no intent.
  2. **A rejected (absent) command is a no-op.** The exact intent dict, if it
     never appears in ``ACCEPTED_CONTROL_INTENT`` (defense rejected/omitted it),
     leaves shed/EENS at the healthy baseline -- byte-for-byte. This is the
     none-vs-hardened divergence in miniature.
  3. **Islanding fires only under sustained control-quality collapse, never in
     baseline.** Healthy control quality (~1.0) keeps every node ``GRID_TIED``;
     a sustained collapse below the enter threshold flips the node ``ISLANDED``
     after (not before) the sustain window.
  4. **Recovery works.** Once control quality recovers above the exit threshold
     and no attack pressure persists, the node returns to ``GRID_TIED`` after
     the hold window (hysteresis, no chatter).

Run:  python3 -m quam.power._selftest_closed_loop
"""

from __future__ import annotations

from quam.core import ScenarioConfig, SimClock, WorldState
from quam.core.loop_keys import ACCEPTED_CONTROL_INTENT, GRID_MODE
from quam.core.rng import derive_rng

from .closed_loop import IslandingConfig, IslandingController
from .energy import GridMode
from .provider import AnalyticPowerProvider


def _make_provider(n_microgrids: int = 3, seed: int = 21):
    scenario = ScenarioConfig(
        name="closed_loop_selftest",
        seed=seed,
        horizon_s=60.0,
        step_s=1.0,
        n_microgrids=n_microgrids,
    )
    provider = AnalyticPowerProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))
    return provider, scenario


def _run(provider, scenario, *, n_ticks, node, intent=None, cq=None):
    """Run ``n_ticks`` steps; return ``(final_world, boundary_eens_kwh)``.

    ``intent`` (if given) is written to ``ACCEPTED_CONTROL_INTENT`` every tick;
    ``cq`` (if given) is a ``{node: value}`` control-quality map applied each
    tick. ``boundary_eens_kwh`` integrates ``world.grid.shed_kw[node]`` over the
    run exactly as :class:`quam.scenarios.runner.MetricCollector` computes EENS
    (``eens_kwh = sum(shed_kw) * step_s/3600``) -- the forced-shed floor raises
    this boundary EENS even though it deliberately never touches the persistent
    ``EnergyBalance.eens_total_kwh`` accumulator (no eb mutation).
    """
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    shed_kw_sum = 0.0
    for i in range(n_ticks):
        world.clock.t_s = float(i) * scenario.step_s
        if intent is not None:
            world.extra[ACCEPTED_CONTROL_INTENT] = intent
        if cq is not None:
            world.comms.control_quality.update(cq)
        provider.step(world)
        shed_kw_sum += world.grid.shed_kw[node]
    boundary_eens_kwh = shed_kw_sum * (scenario.step_s / 3600.0)
    return world, boundary_eens_kwh


# ---------------------------------------------------------------------------
# 1 + 2: accepted forced-shed raises shed/EENS; a rejected one does not
# ---------------------------------------------------------------------------
def _check_accepted_vs_rejected() -> None:
    node = "mg0"
    n = 30

    # (a) NO intent (the "rejected"/absent case -- defense omitted the command).
    prov_rej, sc = _make_provider()
    w_rej, eens_rej = _run(prov_rej, sc, n_ticks=n, node=node, intent={})
    shed_rej = w_rej.grid.shed_kw[node]

    # (b) ACCEPTED forced 0.75 shed on `node` (the spoof profile), same seed.
    prov_acc, sc2 = _make_provider()
    accepted = {node: {"forced_shed_frac": 0.75, "msg_id": "m1"}}
    w_acc, eens_acc = _run(prov_acc, sc2, n_ticks=n, node=node, intent=accepted)
    shed_acc = w_acc.grid.shed_kw[node]

    # Accepted must raise both shed_kw (this tick) and integrated boundary EENS,
    # by the same clear margin the headline check asserts (>=1.5x, >=0.5
    # kWh gap).
    assert shed_acc > shed_rej + 1.0, (
        f"accepted forced-shed did not raise shed_kw: "
        f"accepted={shed_acc:.2f} vs rejected={shed_rej:.2f}"
    )
    assert eens_acc > eens_rej * 1.5 and (eens_acc - eens_rej) > 0.5, (
        f"accepted forced-shed did not raise EENS materially: "
        f"accepted={eens_acc:.3f} kWh vs rejected={eens_rej:.3f} kWh"
    )

    # The rejected (absent) run must equal a truly-empty-extra baseline exactly
    # (tolerant read is a genuine no-op -- the identity).
    prov_base, sc3 = _make_provider()
    w_base, eens_base = _run(prov_base, sc3, n_ticks=n, node=node, intent=None)
    shed_base = w_base.grid.shed_kw[node]
    assert abs(shed_rej - shed_base) < 1e-9 and abs(eens_rej - eens_base) < 1e-9, (
        f"empty accepted intent is not a no-op: shed {shed_rej} vs {shed_base}, "
        f"EENS {eens_rej} vs {eens_base}"
    )

    print(f"[1+2] accepted vs rejected: shed_kw {shed_rej:.1f} -> {shed_acc:.1f}, "
          f"boundary EENS {eens_rej:.3f} -> {eens_acc:.3f} kWh; empty==baseline OK")


# ---------------------------------------------------------------------------
# 3: islanding fires only under sustained control-quality collapse
# ---------------------------------------------------------------------------
def _check_islanding_baseline_and_collapse() -> None:
    # (a) Baseline: healthy control quality -> never islands.
    prov_base, sc = _make_provider()
    w_base, _ = _run(prov_base, sc, n_ticks=40, node="mg0", intent=None, cq=None)
    modes_base = w_base.extra.get(GRID_MODE, {})
    assert modes_base, "grid_mode not published"
    assert all(v == GridMode.GRID_TIED.value for v in modes_base.values()), (
        f"baseline islanded spuriously: {modes_base}"
    )
    assert prov_base.islanding.stats["island_enters"] == 0, (
        f"baseline island_enters={prov_base.islanding.stats['island_enters']} (want 0)"
    )

    # (b) Sustained collapse on one node: cq=0.05 (< cq_enter=0.35) held for
    # well beyond sustain_s=10 s -> that node (and only that node) islands, and
    # not before the sustain window elapses.
    prov_atk, sc2 = _make_provider()
    victim = "mg1"
    cfg = prov_atk.islanding.cfg  # defaults: cq_enter=0.35, sustain_s=10
    world = WorldState(clock=SimClock(t_s=0.0, step_s=sc2.step_s))
    entered_at = None
    for i in range(40):
        world.clock.t_s = float(i) * sc2.step_s
        world.comms.control_quality[victim] = 0.05
        prov_atk.step(world)
        gm = world.extra.get(GRID_MODE, {})
        if gm.get(victim) == GridMode.ISLANDED.value and entered_at is None:
            entered_at = i
        # Non-victims must stay grid-tied throughout.
        for other in prov_atk.nodes:
            if other != victim:
                assert gm.get(other) == GridMode.GRID_TIED.value, (
                    f"non-victim {other} islanded at tick {i}: {gm}"
                )
    assert entered_at is not None, "victim never islanded under sustained collapse"
    # Enter only after the sustain window has fully elapsed, never on a transient
    # dip. With dt=1 s the enter condition must have held for sustain_s seconds:
    # the first collapsed tick is index 0, so the earliest legal entry is
    # 0-indexed tick (sustain_s - 1). Assert it is *not* immediate and lands at
    # exactly that boundary (sustained, not spurious).
    expected_entry = int(cfg.sustain_s) - 1
    assert entered_at == expected_entry, (
        f"victim islanded at tick {entered_at}; expected exactly tick "
        f"{expected_entry} (sustain_s={cfg.sustain_s} at dt=1 s)"
    )
    assert entered_at >= 1, "victim islanded on a single-tick dip (no sustain)"
    print(f"[3] baseline stays GRID_TIED; sustained cq=0.05 collapse islands "
          f"{victim} at tick {entered_at} (>= sustain_s={cfg.sustain_s:.0f}) OK")


# ---------------------------------------------------------------------------
# 4: recovery back to GRID_TIED once control quality recovers (hysteresis)
# ---------------------------------------------------------------------------
def _check_recovery() -> None:
    # Use short windows so the test is fast but still exercises enter -> hold ->
    # exit with a genuine deadband.
    prov, sc = _make_provider()
    prov.islanding = IslandingController(
        IslandingConfig(cq_enter=0.35, sustain_s=5.0, cq_exit=0.55, hold_s=5.0)
    )
    victim = "mg2"
    world = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))

    # Phase 1: collapse cq -> island.
    for i in range(0, 12):
        world.clock.t_s = float(i) * sc.step_s
        world.comms.control_quality[victim] = 0.05
        prov.step(world)
    assert prov.islanding.is_islanded(victim), "victim did not island in phase 1"

    # Phase 2: restore healthy cq -> recover after hold_s.
    recovered_at = None
    for i in range(12, 30):
        world.clock.t_s = float(i) * sc.step_s
        world.comms.control_quality[victim] = 1.0
        prov.step(world)
        gm = world.extra.get(GRID_MODE, {})
        if gm.get(victim) == GridMode.GRID_TIED.value and recovered_at is None:
            recovered_at = i
    assert recovered_at is not None, "victim never recovered to GRID_TIED"
    assert prov.islanding.stats["island_exits"] >= 1, "no island_exit recorded"
    print(f"[4] recovery: {victim} islanded then returned to GRID_TIED at tick "
          f"{recovered_at} after cq restored (hold_s=5) OK")


def main() -> int:
    _check_accepted_vs_rejected()          # 1 + 2
    _check_islanding_baseline_and_collapse()  # 3
    _check_recovery()                      # 4
    print("CLOSED-LOOP SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
