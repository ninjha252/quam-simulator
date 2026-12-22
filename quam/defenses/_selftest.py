"""Self-test for the QuAM v2 defense subpackage.

Fabricates a mixed workload of benign + attack-labeled control messages, drives
it through :class:`PolicyDefenseProvider` over several defense strategies via the
real ``WorldState`` contract (``world.extra["messages"]`` ->
``world.extra["defense_decisions"]``), and asserts:

  1. Every strategy blocks attack traffic strictly more than benign traffic
     (attack block rate > benign block rate).
  2. A hardened strategy yields a materially lower ``false_allow_rate`` than
     ``none`` (v1 reference: none ~0.875 vs plausibility/hardened ~0.167).
  3. The per-message decisions land in ``world.extra["defense_decisions"]`` as
     ``(msg_id, ActionDecision)`` pairs, and the published KPIs are consistent.

Run:  cd quam_v2 && python3 -m quam.defenses._selftest
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from quam.core.config import ScenarioConfig
from quam.core.interfaces import SimClock, WorldState
from quam.core.rng import derive_rng

from quam.comms.messages import ActionDecision, Message, MsgType
from quam.defenses import PolicyDefenseProvider, get_defense_config
from quam.defenses.config import KNOWN_STRATEGIES
from quam.defenses.kpi import summarize_integrity


# ---------------------------------------------------------------------------
# Workload fabrication
# ---------------------------------------------------------------------------

NODES = ["mg1", "mg2", "mg3"]
COORDINATOR = "mg0"
GOOD_SIG = "quam_ctrl_v1"  # matches GateConfig.control_signature_value default


def _benign_setpoint(mid: int, t_s: int, dst: str) -> Message:
    """Legitimate periodic CONTROL_SETPOINT from the coordinator (small shed)."""
    return Message(
        msg_id=mid,
        created_ms=t_s * 1000,
        src=COORDINATOR,
        dst=dst,
        msg_type=MsgType.CONTROL_SETPOINT,
        priority=1,
        deadline_ms=500,
        size_bytes=256,
        requires_auth=True,
        requires_anon=False,
        is_attack=False,
        attack_label="",
        payload={
            "shed_frac_target": 0.05,
            "control_signature": GOOD_SIG,
            "quantum_control_token_valid": 1,
        },
    )


def _benign_priority(mid: int, t_s: int, dst: str, shed: float, deficit: bool) -> Message:
    """Legitimate PRIORITY_ACTION emergency shed from the coordinator.

    Plausible: modest shed AND grid genuinely in deficit (so the plausibility
    checker should pass it). Carries valid signature + quantum token.
    """
    return Message(
        msg_id=mid,
        created_ms=t_s * 1000,
        src=COORDINATOR,
        dst=dst,
        msg_type=MsgType.PRIORITY_ACTION,
        priority=2,
        deadline_ms=250,
        size_bytes=260,
        requires_auth=True,
        requires_anon=False,
        is_attack=False,
        attack_label="",
        payload={
            "action": "shed_load_emergency",
            "shed_frac_target": shed,
            "duration_s": 30,
            "control_signature": GOOD_SIG,
            "quantum_control_token_valid": 1,
            # mark deficit so plausibility sees a justified emergency
            "_test_deficit": bool(deficit),
        },
    )


def _spoof_priority(mid: int, t_s: int, src: str, dst: str) -> Message:
    """Spoofed PRIORITY_ACTION: large unjustified emergency shed into a healthy
    grid, forged source, no valid control signature / quantum token."""
    return Message(
        msg_id=mid,
        created_ms=t_s * 1000,
        src=src,
        dst=dst,
        msg_type=MsgType.PRIORITY_ACTION,
        priority=2,
        deadline_ms=220,
        size_bytes=260,
        requires_auth=True,
        requires_anon=False,
        is_attack=True,
        attack_label="priority_spoof",
        payload={
            "action": "shed_load_emergency",
            "forced_shed_frac": 0.75,
            "shed_frac_target": 0.75,
            "harm_duration_s": 45,
            # no control_signature, no valid quantum token -> fails hardened authz
        },
    )


def _build_workload() -> List[Tuple[int, Message]]:
    """Return a list of (t_s, Message) covering benign + attack traffic.

    Designed so the grid stays healthy for the attack windows (low shed), the
    spoof commands are large + unjustified, and one attacker fans out to several
    nodes (exercising the cross-node correlator)."""
    work: List[Tuple[int, Message]] = []
    mid = 1

    # Steady benign control-setpoint traffic from the coordinator to all nodes.
    for t in range(0, 40, 5):
        for dst in NODES:
            work.append((t, _benign_setpoint(mid, t, dst)))
            mid += 1

    # A handful of LEGITIMATE priority actions (plausible: real deficit, modest shed).
    for i, dst in enumerate(NODES):
        t = 8 + i
        work.append((t, _benign_priority(mid, t, dst, shed=0.20, deficit=True)))
        mid += 1

    # Attack 1: repeated spoof from a forged source to mg1 (replay-ish, large shed).
    attacker = "mgX"
    for t in (12, 14, 16, 18):
        work.append((t, _spoof_priority(mid, t, attacker, "mg1")))
        mid += 1

    # Attack 2: coordinated fan-out from one source across all nodes quickly.
    for j, dst in enumerate(NODES):
        t = 20 + j
        work.append((t, _spoof_priority(mid, t, "mgY", dst)))
        mid += 1

    # Attack 3: more spoofs spread over time to other nodes.
    for k, dst in enumerate(["mg2", "mg3", "mg2", "mg3"]):
        t = 26 + k
        work.append((t, _spoof_priority(mid, t, "mgZ", dst)))
        mid += 1

    # Attack 4: high-rate spoof FLOOD from a single source to a single node.
    # Many messages within a few seconds so rate-limiters (per-source / global /
    # source-global) engage. Benign traffic stays low-rate, so this is what makes
    # "attacks blocked > benign blocked" hold even for pure rate-limit strategies.
    for t in (30, 30, 30, 31, 31, 31, 32, 32, 32, 33, 33, 33):
        work.append((t, _spoof_priority(mid, t, "mgFlood", "mg1")))
        mid += 1

    return work


# ---------------------------------------------------------------------------
# Drive the workload through the real provider / WorldState contract
# ---------------------------------------------------------------------------

def _run_strategy(strategy: str) -> Tuple[Dict[str, object], List[Tuple[int, ActionDecision]]]:
    """Run the fabricated workload through PolicyDefenseProvider for one strategy.

    Returns (kpi_summary, all_decisions). Healthy grid is published on
    ``world.grid`` so the plausibility checker sees the spoofs as implausible and
    the legit deficit-justified priority actions as plausible.
    """
    scenario = ScenarioConfig(
        name=f"defselftest::{strategy}",
        seed=7,
        horizon_s=40,
        step_s=1,
        n_microgrids=3,
        params={"defense": strategy, "degraded_threshold": "moderate"},
    )
    provider = PolicyDefenseProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))

    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    # Healthy baseline grid: nodes mostly served, little shed -> low deficit ratio.
    for n in NODES:
        world.grid.served_kw[n] = 100.0
        world.grid.shed_kw[n] = 0.0
        world.comms.control_quality[n] = 1.0
    world.grid.frequency_hz = 60.0
    # Quantum disturbance on one link: QBER above the IDS alert threshold (0.025)
    # so intrusion-based strategies have something to react to, but well below the
    # BB84 secret-fraction collapse so the derived SF stays healthy enough that
    # 'none' (no degraded block) still lets attacks through. This mirrors a
    # quantum-disturbance attack co-occurring with the spoof campaign.
    world.quantum.link_qber = {"mg0-mg1": 0.05, "mg1-mg2": 0.01, "mg2-mg3": 0.01}

    work = _build_workload()
    by_tick: Dict[int, List[Message]] = {}
    for t_s, msg in work:
        by_tick.setdefault(t_s, []).append(msg)

    n_steps = scenario.n_steps
    all_decisions: List[Tuple[int, ActionDecision]] = []
    for i in range(n_steps):
        world.clock.t_s = float(i)
        tick_msgs = by_tick.get(i, [])

        # Reset to a HEALTHY grid each tick, then apply a genuine deficit only at
        # nodes carrying a deficit-justified legit priority action this tick. This
        # keeps the grid healthy during the spoof windows (so the plausibility
        # checker sees the 0.75 spoof shed as implausible) while letting the modest
        # legit emergency shed pass (real deficit present).
        for n in NODES:
            world.grid.served_kw[n] = 100.0
            world.grid.shed_kw[n] = 0.0
        for m in tick_msgs:
            if (m.payload or {}).get("_test_deficit"):
                world.grid.served_kw[m.dst] = 60.0
                world.grid.shed_kw[m.dst] = 40.0  # deficit_ratio ~ 0.4 at this node

        world.extra["messages"] = tick_msgs
        provider.step(world)

        # F3: defense_decisions is now reset each tick (the
        # loop_keys "rewritten each tick" contract), so accumulate this tick's
        # verdicts locally rather than tracking a growing offset into one list.
        tick_decisions = world.extra.get("defense_decisions", [])
        assert isinstance(tick_decisions, list)
        for entry in tick_decisions:
            assert isinstance(entry, tuple) and len(entry) == 2, entry
            mid, dec = entry
            assert isinstance(mid, int)
            assert isinstance(dec, ActionDecision)
            assert dec.decision in ("allow", "block", "ignore"), dec
        all_decisions.extend(tick_decisions)

    kpis = dict(world.extra["defense_kpis"])
    return kpis, all_decisions


# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------

def _attack_vs_benign_block_rates(kpis: Dict[str, object]) -> Tuple[float, float]:
    attack_total = int(kpis["n_attack_action_msgs"])
    legit_total = int(kpis["n_legit_action_msgs"])
    attack_blocked = int(kpis["attack_blocked_count"])
    legit_blocked = int(kpis["legit_blocked_count"])
    a = attack_blocked / attack_total if attack_total else 0.0
    b = legit_blocked / legit_total if legit_total else 0.0
    return a, b


def main() -> None:
    # Sanity: every contract-required strategy resolves to a config.
    required = (
        "none", "ratelimit_v2", "intrusion_v2", "plausibility", "correlation",
        "quarantine_v2", "hardened", "hardened_balanced", "hardened_strong",
        "quantum_only",
    )
    for s in required:
        assert s in KNOWN_STRATEGIES, f"strategy missing from factory: {s}"
        cfg = get_defense_config(s)
        assert cfg is not None
    print(f"[factory]  {len(KNOWN_STRATEGIES)} strategies; required set present OK")

    # --- Baseline: none ---
    none_kpis, none_decisions = _run_strategy("none")
    none_fa = float(none_kpis["false_allow_rate"])
    assert none_decisions, "no decisions recorded for 'none'"
    print(
        f"[none]     false_allow_rate={none_fa:.3f} "
        f"false_block_rate={float(none_kpis['false_block_rate']):.3f} "
        f"(attacks={none_kpis['n_attack_action_msgs']}, legit={none_kpis['n_legit_action_msgs']})"
    )
    # 'none' should allow essentially all attacks -> high false-allow.
    assert none_fa > 0.5, f"'none' should let attacks through, got false_allow_rate={none_fa}"

    # --- Behavioral / hardened strategies block attacks more than benign ---
    tested = ["ratelimit_v2", "intrusion_v2", "plausibility", "correlation",
              "quarantine_v2", "hardened", "hardened_strong"]
    fa_by_strategy: Dict[str, float] = {"none": none_fa}
    for strat in tested:
        kpis, decisions = _run_strategy(strat)
        assert decisions, f"no decisions recorded for {strat}"
        a_rate, b_rate = _attack_vs_benign_block_rates(kpis)
        fa = float(kpis["false_allow_rate"])
        fb = float(kpis["false_block_rate"])
        fa_by_strategy[strat] = fa
        print(
            f"[{strat:14s}] attack_block={a_rate:.3f} benign_block={b_rate:.3f} "
            f"false_allow={fa:.3f} false_block={fb:.3f}"
        )
        # Core assertion: attacks blocked strictly more than benign traffic.
        assert a_rate > b_rate, (
            f"{strat}: attacks must be blocked more than benign "
            f"(attack_block={a_rate:.3f} <= benign_block={b_rate:.3f})"
        )

    # --- Hardened materially beats 'none' on false_allow_rate ---
    # v1 reference: none ~0.875 vs plausibility/hardened ~0.167. Require the
    # hardened profile cut the false-allow rate by at least half vs none, and
    # land below a clearly-better absolute ceiling.
    hardened_fa = fa_by_strategy["hardened"]
    plausibility_fa = fa_by_strategy["plausibility"]
    assert hardened_fa <= 0.5 * none_fa, (
        f"hardened false_allow_rate ({hardened_fa:.3f}) not materially below "
        f"none ({none_fa:.3f})"
    )
    assert hardened_fa < 0.35, f"hardened false_allow_rate too high: {hardened_fa:.3f}"
    assert plausibility_fa < none_fa, (
        f"plausibility false_allow_rate ({plausibility_fa:.3f}) should beat none ({none_fa:.3f})"
    )
    print(
        f"[compare]  false_allow_rate  none={none_fa:.3f}  "
        f"plausibility={plausibility_fa:.3f}  hardened={hardened_fa:.3f}  OK"
    )

    # --- KPI helper consistency: summarize_integrity over recorded pairs ---
    # Rebuild (msg, decision) pairs for 'hardened' and confirm the standalone
    # summarizer matches the provider's published false_allow_rate.
    work = _build_workload()
    msg_by_id = {m.msg_id: m for _, m in work}
    h_kpis, h_decisions = _run_strategy("hardened")
    pairs = [(msg_by_id[mid], dec) for (mid, dec) in h_decisions if mid in msg_by_id]
    standalone = summarize_integrity(pairs)
    assert abs(float(standalone["false_allow_rate"]) - float(h_kpis["false_allow_rate"])) < 1e-9
    assert abs(float(standalone["false_block_rate"]) - float(h_kpis["false_block_rate"])) < 1e-9
    print("[kpi]      summarize_integrity matches provider KPIs OK")

    print("DEFENSE SELFTEST OK")


if __name__ == "__main__":
    main()
