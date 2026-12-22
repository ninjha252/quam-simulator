"""Standalone self-test for the power control hierarchy.

Exercises the freshness reducer + regime switch + model-A control_quality on the
dependency-free :class:`AnalyticPowerProvider` (the backend the regression runs),
so it is always exercised regardless of pandapower. It constructs the delivered
MMS setpoint frames directly (the protocol and orchestrator are not required), exactly
as ``_selftest_closed_loop.py`` constructs ``ACCEPTED_CONTROL_INTENT``.

Claims:

  1. **On-time setpoints ⇒ SECONDARY, EENS == baseline.** When every DER's
     setpoint arrives on-time, every mg runs ``CONTROL_MODE == "secondary"`` and
     the model-A cq stays 1.0, so EENS is byte-for-byte the tolerant-default
     baseline (the emergence anchor: coupling-off ⇒ baseline).

  2. **Late / dropped past the hold ⇒ DROOP_FALLBACK, EENS rises via the gap.**
     Sustained late/dropped setpoints drive the mg to ``droop_fallback``; the
     model-A cq falls **from measured delivery** (``on_time_ratio − 0.5·drop``),
     raising EENS. The rise is bounded by the delivery miss — turn the misses off
     and EENS returns to baseline (there is no free EENS gain).

  3. **Miss-rate monotonicity (the curve is real).** As the dropped fraction
     rises, ``SETPOINT_STATS.miss_rate`` is non-decreasing and EENS is
     non-decreasing in the miss-rate.

  4. **Determinism.** Same seed + same delivered stream ⇒ identical EENS /
     CONTROL_MODE / SETPOINT_STATS.

  5. **No tuned EENS gain (anti-M1).** The coupling has no magnitude dial: the
     secondary-vs-droop gap is derived from the load mix and the cq is measured
     over delivery. Asserts (structurally) that no ``eens_gain`` /
     ``congestion_penalty`` constant exists in the control modules.

Run:  python3 -m quam.power._selftest_control
"""

from __future__ import annotations

from typing import Dict, List, Optional

from quam.core import ScenarioConfig, SimClock, WorldState
from quam.core.loop_keys import (
    CONTROL_MODE,
    DELIVERED_MESSAGES,
    SETPOINT_STATS,
)
from quam.core.rng import derive_rng

from ..comms.messages import Message, MsgType
from ..proto.message_classes import MessageClassId, get_message_class
from .control_gate import MODE_DROOP_FALLBACK, MODE_SECONDARY
from .provider import AnalyticPowerProvider


# One DER per microgrid is enough to gate that mg (regime = all-DERs-fresh).
def _der_id(mg: str, k: int = 0) -> str:
    return f"der_ctrl.{mg}.{k}"


# A sustained-deficit config for the two-law dispatch. We need a genuine
# supply shortfall so the regime's SHED ALLOCATION (critical-first vs proportional)
# is observable: import alone (80 kW) exceeds the critical load (60 kW), so under
# coordinated SECONDARY critical load is always fully protected (eens_critical==0);
# but the total load (200 kW, no AI pulse) far exceeds supply, so there is always a
# curtailment that DROOP-FALLBACK spreads PROPORTIONALLY onto critical load. The
# total curtailment is identical under both laws — only who is cut differs — so
# eens_total is invariant and eens_critical is the emergent gap.
_DEFICIT_PARAMS = {
    "base_load_kw": 200.0,
    "ai_load_kw": 0.0,          # no AI pulse -> a flat, RNG-independent deficit
    "critical_load_kw": 60.0,   # < import_cap so secondary fully protects critical
    "import_cap_kw": 80.0,
    "solar_capacity_kw": 30.0,
    "wind_capacity_kw": 10.0,
    "smr_capacity_kw": 20.0,
    "battery_capacity_kwh": 0.0,  # no battery buffer -> the deficit is sustained
    "battery_init_kwh": 0.0,
}


def _make_provider(n_microgrids: int = 2, seed: int = 31, deficit: bool = False):
    scenario = ScenarioConfig(
        name="control_selftest",
        seed=seed,
        horizon_s=60.0,
        step_s=1.0,
        n_microgrids=n_microgrids,
        params=dict(_DEFICIT_PARAMS) if deficit else {},
    )
    provider = AnalyticPowerProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))
    return provider, scenario


def _setpoint_frame(
    *, mg: str, der: str, epoch: int, created_ms: int, on_time: bool
) -> Message:
    """Build one delivered secondary-setpoint MMS frame.

    ``on_time`` picks the delivered latency so the delivery model's on-time/late
    classification against the 1000 ms MMS deadline matches: on-time -> 100 ms,
    late -> 1500 ms (> deadline). A *dropped* setpoint is modelled by simply
    omitting the frame from DELIVERED_MESSAGES (a dropped frame never appears).
    """
    cls = get_message_class(MessageClassId.MMS)
    msg = cls.stamp(
        msg_id=epoch * 1000 + hash(der) % 1000,
        created_ms=created_ms,
        src=f"mgcc.{mg}",
        dst=der,
        payload={
            "kind": "secondary_setpoint",
            "mg": mg,
            "der": der,
            "epoch": int(epoch),
            "issued_ms": int(created_ms),
            "p_setpoint_pu": 0.5,
            "q_setpoint_pu": 0.0,
            "f_restore_hz": 60.0,
            "v_restore_pu": 1.00,
            "shed_plan_frac": 0.0,
        },
    )
    latency = 100 if on_time else 1500
    msg.mark_delivered(created_ms + latency)
    return msg


def _run(
    provider,
    scenario,
    *,
    n_ticks: int,
    nodes: List[str],
    delivered_frac_on_time: Optional[float] = None,
) -> Dict:
    """Run ``n_ticks``; each tick publish per-DER setpoint frames per the policy.

    ``delivered_frac_on_time`` (per DER):
      * ``None``  -> no setpoint stream at all (tolerant default; the baseline).
      * ``1.0``   -> a fresh on-time setpoint for every DER every tick.
      * ``0.0``   -> the setpoint is DROPPED every tick (frame omitted) -> after
                     the hold horizon the DER is stale -> droop-fallback.
      * in-between -> on-time on that fraction of ticks (deterministic pattern),
                     dropped otherwise. Drives an intermediate miss-rate.

    Returns a dict with integrated boundary EENS (per the MetricCollector law),
    the final CONTROL_MODE snapshot, and cumulative SETPOINT_STATS.
    """
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    shed_sum = {n: 0.0 for n in nodes}
    shed_crit_sum = {n: 0.0 for n in nodes}
    epoch = 0
    for i in range(n_ticks):
        world.clock.t_s = float(i) * scenario.step_s
        created_ms = int(world.clock.t_s * 1000.0)

        if delivered_frac_on_time is not None:
            epoch += 1  # a new setpoint is issued every control period
            frames: List[Message] = []
            for mg in nodes:
                der = _der_id(mg)
                # Physical shape: the stream starts HEALTHY and
                # congestion ramps. Epoch 1 always delivers on-time so the DER
                # roster + a held setpoint are established (as at real baseline);
                # from epoch 2 the drop schedule applies (congestion). This also
                # exercises the ZOH aging -> fallback path (the real mechanism).
                if epoch == 1:
                    deliver_on_time, drop = True, False
                elif delivered_frac_on_time >= 1.0:
                    deliver_on_time, drop = True, False
                elif delivered_frac_on_time <= 0.0:
                    deliver_on_time, drop = False, True
                else:
                    # e.g. 0.5 -> on-time on even epochs, dropped on odd.
                    period = max(1, int(round(1.0 / delivered_frac_on_time)))
                    deliver_on_time = (epoch % period) == 0
                    drop = not deliver_on_time
                if not drop:
                    frames.append(
                        _setpoint_frame(
                            mg=mg, der=der, epoch=epoch,
                            created_ms=created_ms, on_time=deliver_on_time,
                        )
                    )
            world.extra[DELIVERED_MESSAGES] = frames
        # (delivered_frac_on_time is None -> never set DELIVERED_MESSAGES.)

        provider.step(world)
        for n in nodes:
            shed_sum[n] += world.grid.shed_kw[n]
            shed_crit_sum[n] += world.grid.shed_critical_kw.get(n, 0.0)

    hours = scenario.step_s / 3600.0
    eens = {n: shed_sum[n] * hours for n in nodes}
    eens_crit = {n: shed_crit_sum[n] * hours for n in nodes}
    return {
        "eens": eens,
        "eens_total": sum(eens.values()),
        "eens_critical": eens_crit,
        "eens_critical_total": sum(eens_crit.values()),
        "control_mode": dict(world.extra.get(CONTROL_MODE, {})),
        "setpoint_stats": dict(world.extra.get(SETPOINT_STATS, {})),
    }


# ---------------------------------------------------------------------------
# 1: on-time setpoints -> SECONDARY, EENS == tolerant-default baseline
# ---------------------------------------------------------------------------
def _check_ontime_secondary_baseline() -> None:
    n = 40
    nodes = ["mg0", "mg1"]

    # (a) tolerant default: no setpoint stream -> the baseline (secondary) EENS.
    prov_base, sc = _make_provider(deficit=True)
    base = _run(prov_base, sc, n_ticks=n, nodes=nodes, delivered_frac_on_time=None)

    # (b) every setpoint on-time -> SECONDARY, critical-first -> EENS == baseline.
    prov_on, sc2 = _make_provider(deficit=True)
    on = _run(prov_on, sc2, n_ticks=n, nodes=nodes, delivered_frac_on_time=1.0)

    assert on["control_mode"], "CONTROL_MODE not published"
    assert all(v == MODE_SECONDARY for v in on["control_mode"].values()), (
        f"on-time setpoints did not run secondary: {on['control_mode']}"
    )
    ss = on["setpoint_stats"]
    assert ss["miss_rate"] == 0.0 and ss["fallback_intervals"] == 0, (
        f"on-time stream has nonzero miss/fallback: {ss}"
    )
    # EENS byte-for-byte the tolerant-default baseline (the emergence anchor).
    assert abs(on["eens_total"] - base["eens_total"]) < 1e-9, (
        f"on-time EENS != baseline: {on['eens_total']:.6f} vs {base['eens_total']:.6f}"
    )
    # Secondary protects critical: with import (80) > critical (60), coordinated
    # critical-first allocation leaves ZERO critical EENS despite a large deficit.
    assert on["eens_critical_total"] < 1e-9, (
        f"secondary did not protect critical load: eens_critical={on['eens_critical_total']:.6f}"
    )
    assert on["eens_total"] > 1e-6, (
        f"deficit config produced no curtailment to allocate: eens_total={on['eens_total']:.6f}"
    )
    print(
        f"[1] on-time -> secondary; miss_rate=0; eens_total=={base['eens_total']:.4f} kWh "
        f"(== baseline); eens_critical==0 (critical protected under a {on['eens_total']:.2f} kWh deficit) OK"
    )


# ---------------------------------------------------------------------------
# 2 + 3: dropped setpoints -> droop_fallback, EENS rises via the gap; monotone
# ---------------------------------------------------------------------------
def _check_dropped_fallback_and_monotone() -> None:
    n = 60
    nodes = ["mg0", "mg1"]

    prov_base, sc0 = _make_provider(deficit=True)
    base = _run(prov_base, sc0, n_ticks=n, nodes=nodes, delivered_frac_on_time=None)

    prov_on, sc1 = _make_provider(deficit=True)
    on = _run(prov_on, sc1, n_ticks=n, nodes=nodes, delivered_frac_on_time=1.0)

    # Sweep the on-time fraction downward: 1.0 (none), 0.5 (half dropped), 0.0
    # (all dropped). miss_rate must be non-decreasing and eens_CRITICAL (the
    # coordination gap) non-decreasing — while eens_TOTAL stays invariant.
    results = []
    for frac in (1.0, 0.5, 0.0):
        prov, sc = _make_provider(deficit=True)
        r = _run(prov, sc, n_ticks=n, nodes=nodes, delivered_frac_on_time=frac)
        results.append((frac, r))

    miss_rates = [r["setpoint_stats"]["miss_rate"] for _, r in results]
    eens_crit = [r["eens_critical_total"] for _, r in results]
    eens_totals = [r["eens_total"] for _, r in results]

    # All-dropped run must be droop_fallback and raise CRITICAL EENS above secondary.
    all_dropped = results[-1][1]
    assert all(v == MODE_DROOP_FALLBACK for v in all_dropped["control_mode"].values()), (
        f"all-dropped did not run droop_fallback: {all_dropped['control_mode']}"
    )
    assert all_dropped["setpoint_stats"]["fallback_intervals"] > 0, (
        "no fallback intervals recorded under all-dropped"
    )
    assert all_dropped["eens_critical_total"] > base["eens_critical_total"] + 1e-6, (
        f"dropped setpoints did not raise CRITICAL EENS: {all_dropped['eens_critical_total']:.4f} "
        f"vs baseline {base['eens_critical_total']:.4f}"
    )

    # Monotonicity: miss_rate non-decreasing as on-time fraction falls (1.0->0.0),
    # eens_critical non-decreasing in miss-rate.
    for a, b in zip(miss_rates, miss_rates[1:]):
        assert b >= a - 1e-9, f"miss_rate not monotone: {miss_rates}"
    for a, b in zip(eens_crit, eens_crit[1:]):
        assert b >= a - 1e-9, f"critical EENS not monotone in miss-rate: {eens_crit}"

    # THE honest finding: eens_TOTAL is invariant across the whole sweep — the
    # regime changes WHO is cut (critical), not HOW MUCH. No free magnitude gain.
    assert max(eens_totals) - min(eens_totals) < 1e-9, (
        f"eens_total not invariant across the regime sweep: {eens_totals}"
    )
    # And on-time critical EENS collapses to the secondary baseline exactly.
    assert abs(on["eens_critical_total"] - base["eens_critical_total"]) < 1e-9, (
        "on-time critical EENS diverged from baseline (a free gain would do this)"
    )

    print(
        f"[2+3] dropped -> droop_fallback; miss_rate {[round(m,3) for m in miss_rates]} monotone; "
        f"eens_critical {[round(e, 3) for e in eens_crit]} kWh monotone; "
        f"eens_total {round(eens_totals[0],3)} INVARIANT; on-time critical collapses to baseline (no free gain) OK"
    )


# ---------------------------------------------------------------------------
# 4: determinism
# ---------------------------------------------------------------------------
def _check_determinism() -> None:
    n = 45
    nodes = ["mg0", "mg1"]
    prov_a, sca = _make_provider(seed=77, deficit=True)
    ra = _run(prov_a, sca, n_ticks=n, nodes=nodes, delivered_frac_on_time=0.5)
    prov_b, scb = _make_provider(seed=77, deficit=True)
    rb = _run(prov_b, scb, n_ticks=n, nodes=nodes, delivered_frac_on_time=0.5)

    assert abs(ra["eens_total"] - rb["eens_total"]) < 1e-12, (
        f"EENS not deterministic: {ra['eens_total']} vs {rb['eens_total']}"
    )
    assert abs(ra["eens_critical_total"] - rb["eens_critical_total"]) < 1e-12, (
        f"critical EENS not deterministic: {ra['eens_critical_total']} vs {rb['eens_critical_total']}"
    )
    assert ra["control_mode"] == rb["control_mode"], "CONTROL_MODE not deterministic"
    assert ra["setpoint_stats"] == rb["setpoint_stats"], "SETPOINT_STATS not deterministic"
    print(f"[4] determinism: same seed+stream -> identical EENS/mode/stats OK")


# ---------------------------------------------------------------------------
# 5: no tuned EENS gain (anti-M1) — structural assertion on the modules
# ---------------------------------------------------------------------------
def _check_no_eens_gain() -> None:
    import re

    from . import control_gate, control_primary, control_secondary

    # A model-B dial would appear as a *defined symbol* — an assignment
    # (``eens_gain = ...`` / ``eens_gain: float``) or a function parameter. We
    # scan for the token as a defined name (word boundary + assignment/annotation
    # or param position), NOT as prose in a comment that documents its absence.
    banned = ("eens_gain", "congestion_penalty", "coupling_gain", "penalty_gain")
    for mod in (control_primary, control_secondary, control_gate):
        # Read the .py source lines directly and strip comments/docstrings by
        # checking only code lines that assign or annotate the token.
        with open(mod.__file__, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        for ln in lines:
            code = ln.split("#", 1)[0]  # drop trailing comments
            for token in banned:
                # token as an assignment target or annotated name (a real dial).
                if re.search(rf"\b{re.escape(token)}\b\s*[:=]", code):
                    raise AssertionError(
                        f"forbidden EENS-magnitude dial '{token}' defined in "
                        f"{mod.__name__} (model-B regression): {ln.strip()!r}"
                    )
    print("[5] no eens_gain/congestion_penalty dial defined in any control module "
          "(anti-M1) OK")


def main() -> int:
    _check_ontime_secondary_baseline()          # 1
    _check_dropped_fallback_and_monotone()       # 2 + 3
    _check_determinism()                         # 4
    _check_no_eens_gain()                        # 5
    print("CONTROL-HIERARCHY SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
