"""Self-test for the analytic threat provider.

Run:  cd quam_v2 && python3 -m quam.threats._selftest

Builds a WorldState with seeded adjacent quantum links (as the quantum provider
would publish), runs ``AnalyticThreatProvider`` across attack windows, and
asserts:

  * attack messages are emitted with ``is_attack=True`` + a non-empty
    ``attack_label`` and the correct :class:`MsgType` per attack;
  * every message's ``src``/``dst`` is an existing node, and key-exhaustion
    targets land on EXISTING adjacent links (``world.quantum.link_qber``);
  * spoof / insider record malicious ``control_intent`` for the victim with a
    sane ``forced_shed_frac``;
  * key exhaustion only raises QBER on existing links (never invents one) and
    respects the QBER cap;
  * the per-attack windows gate injection (nothing before ``start_s`` / after
    ``end_s``), and aggregate ``threat_stats`` are consistent with the emitted
    traffic.
"""
from __future__ import annotations

from typing import Dict, List

from quam.core import ScenarioConfig, SimClock, WorldState, derive_rng
from quam.comms.messages import MsgType
from quam.threats import AnalyticThreatProvider


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _seed_quantum_links(world: WorldState, n: int, base_qber: float = 0.01) -> List[str]:
    """Publish the adjacent chain links mg{i}-mg{i+1}, as the quantum provider does."""
    links = [f"mg{i}-mg{i + 1}" for i in range(n - 1)]
    for lk in links:
        world.quantum.link_qber[lk] = base_qber
    return links


def _run(scenario: ScenarioConfig, steps: int, base_qber: float = 0.01):
    provider = AnalyticThreatProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))

    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    links = _seed_quantum_links(world, scenario.n_microgrids, base_qber)

    per_step_msgs: List[int] = []
    for i in range(steps):
        world.clock.t_s = i * scenario.step_s
        before = len(world.extra.get("messages", []))
        provider.step(world)
        after = len(world.extra.get("messages", []))
        per_step_msgs.append(after - before)
    return provider, world, links, per_step_msgs


# ---------------------------------------------------------------------------
# Test 1: all three attacks, full validation of emitted traffic
# ---------------------------------------------------------------------------

def _check_all_attacks() -> None:
    n = 4
    scenario = ScenarioConfig(
        name="threat_selftest",
        seed=23,
        horizon_s=60,
        step_s=1.0,
        n_microgrids=n,
        params={
            "attacks": ["spoof", "key_exhaust", "insider"],
            "attack_start_s": 10.0,
            "attack_end_s": 20.0,
            "spoof": {"victim": "mg2", "forced_shed_frac": 0.75},
            "key_exhaust": {"rate_per_s": 3.0, "qber_delta_per_msg": 0.01, "qber_cap": 0.30},
            "insider": {"victim": "mg3", "rate_per_s": 1.0},
        },
    )
    steps = 30
    provider, world, links, per_step = _run(scenario, steps)
    nodes = set(f"mg{i}" for i in range(n))
    link_set = set(links)

    msgs = world.extra.get("messages", [])
    assert msgs, "no attack messages emitted at all"

    # Window gating: nothing emitted before start (t<10) or at/after end (t>=20).
    for i, count in enumerate(per_step):
        t = i * scenario.step_s
        if t < 10.0 or t >= 20.0:
            assert count == 0, f"messages emitted outside window at t={t}: {count}"
    in_window = sum(c for i, c in enumerate(per_step) if 10.0 <= i * scenario.step_s < 20.0)
    assert in_window == len(msgs), (in_window, len(msgs))

    # Every message: attack-flagged, labelled, valid endpoints, known type.
    by_label: Dict[str, int] = {}
    msg_ids = []
    for m in msgs:
        assert m.is_attack is True, f"message not flagged is_attack: {m}"
        assert m.attack_label, f"empty attack_label: {m}"
        assert m.msg_type in (MsgType.PRIORITY_ACTION, MsgType.CONTROL_SETPOINT), m.msg_type
        assert m.src in nodes, f"unknown src {m.src}"
        assert m.dst in nodes, f"unknown dst {m.dst}"
        assert m.src != m.dst, f"self-addressed message {m.src}->{m.dst}"
        by_label[m.attack_label] = by_label.get(m.attack_label, 0) + 1
        msg_ids.append(m.msg_id)

    # Message ids are unique and monotonically increasing (single id stream).
    assert len(set(msg_ids)) == len(msg_ids), "duplicate msg_ids"
    assert msg_ids == sorted(msg_ids), "msg_ids not monotonic"

    # Each configured attack actually produced its labelled traffic.
    assert by_label.get("priority_spoof", 0) >= 1, by_label
    assert by_label.get("key_exhaust", 0) >= 1, by_label
    assert by_label.get("insider_threat", 0) >= 1, by_label

    # Spoof = exactly one PRIORITY_ACTION (one-shot) to mg2 with forced shed 0.75.
    spoof_msgs = [m for m in msgs if m.attack_label == "priority_spoof"]
    assert len(spoof_msgs) == 1, f"spoof should fire once, got {len(spoof_msgs)}"
    sm = spoof_msgs[0]
    assert sm.msg_type == MsgType.PRIORITY_ACTION and sm.dst == "mg2"
    assert sm.requires_auth is True
    assert abs(float(sm.payload["forced_shed_frac"]) - 0.75) < 1e-9
    # Quantum-token forgery attempt is present and flagged as forged.
    assert sm.payload.get("quantum_token_forged") is True
    assert "quantum_control_token" in sm.payload

    # Key exhaustion: CONTROL_SETPOINT on existing adjacent links, shed=0.
    exhaust_msgs = [m for m in msgs if m.attack_label == "key_exhaust"]
    for m in exhaust_msgs:
        assert m.msg_type == MsgType.CONTROL_SETPOINT, m.msg_type
        assert m.requires_auth is True
        assert float(m.payload["shed_frac_target"]) == 0.0
        # The src-dst pair must be the endpoints of an EXISTING adjacent link.
        from quam.comms.network import link_key

        assert link_key(m.src, m.dst) in link_set, (m.src, m.dst, link_set)
        assert m.payload["target_link"] in link_set

    # Insider: PRIORITY_ACTION to mg3, subtle shed in [0.08, 0.20], valid signature.
    insider_msgs = [m for m in msgs if m.attack_label == "insider_threat"]
    assert insider_msgs, "no insider messages"
    for m in insider_msgs:
        assert m.msg_type == MsgType.PRIORITY_ACTION and m.dst == "mg3"
        shed = float(m.payload["forced_shed_frac"])
        assert 0.08 <= shed <= 0.20, f"insider shed out of subtle range: {shed}"
        assert m.payload.get("control_signature") == "quam_ctrl_v1"
        assert m.payload.get("insider") is True

    # control_intent recorded for both spoof victim (mg2) and insider victim (mg3).
    intents = world.extra.get("control_intent", {})
    assert "mg2" in intents and "mg3" in intents, intents
    assert abs(float(intents["mg2"]["forced_shed_frac"]) - 0.75) < 1e-9
    assert 0.08 <= float(intents["mg3"]["forced_shed_frac"]) <= 0.20

    # QBER perturbation: existing links raised above baseline, capped at 0.30,
    # and NO new links were invented.
    qber = world.quantum.link_qber
    assert set(qber.keys()) == link_set, f"links changed/invented: {set(qber.keys())} vs {link_set}"
    raised = [lk for lk in links if qber[lk] > 0.01 + 1e-9]
    assert raised, f"key exhaustion raised no QBER: {qber}"
    for lk in links:
        assert qber[lk] <= 0.30 + 1e-9, f"QBER above cap on {lk}: {qber[lk]}"
    # Fidelity refresh is present-only: this world never published link_fidelity
    # (only a quantum provider does), so the perturbation must not invent it.
    assert world.quantum.link_fidelity == {}, (
        f"perturbation invented link_fidelity entries: {world.quantum.link_fidelity}"
    )

    # Stats sanity: published, and consistent with emitted/recorded traffic.
    stats = world.extra.get("threat_stats", {})
    assert set(stats.keys()) == {"spoof", "key_exhaust", "insider"}, stats
    assert stats["spoof"]["spoof_messages"] == len(spoof_msgs)
    assert stats["spoof"]["control_intents_recorded"] == 1
    assert stats["key_exhaust"]["exhaust_messages"] == len(exhaust_msgs)
    assert stats["key_exhaust"]["links_perturbed"] >= 1
    assert stats["insider"]["insider_messages"] == len(insider_msgs)
    assert stats["insider"]["control_intents_recorded"] == len(insider_msgs)

    # Key-exhaustion mean rate (3/s over a 10 s window) should be ~30 messages.
    assert 25 <= len(exhaust_msgs) <= 35, f"exhaust count off mean: {len(exhaust_msgs)}"

    print(
        f"[all-attacks] {len(msgs)} msgs "
        f"(spoof={len(spoof_msgs)}, exhaust={len(exhaust_msgs)}, insider={len(insider_msgs)}); "
        f"QBER raised on {len(raised)}/{len(links)} links; window-gated OK"
    )


# ---------------------------------------------------------------------------
# Test 2: empty / disabled config is a clean no-op
# ---------------------------------------------------------------------------

def _check_noop() -> None:
    scenario = ScenarioConfig(
        name="threat_noop", seed=1, horizon_s=10, step_s=1.0, n_microgrids=3, params={}
    )
    provider, world, _links, per_step = _run(scenario, steps=10)
    assert provider.scheduled == [], "scheduled attacks should be empty with no params"
    assert sum(per_step) == 0, "no messages should be emitted when no attacks configured"
    assert "messages" not in world.extra or world.extra["messages"] == []
    # Quantum links must be untouched.
    assert all(abs(v - 0.01) < 1e-12 for v in world.quantum.link_qber.values())
    print("[no-op]       disabled config emits nothing, leaves WorldState clean OK")


# ---------------------------------------------------------------------------
# Test 3: determinism — same seed -> identical message stream
# ---------------------------------------------------------------------------

def _check_determinism() -> None:
    params = {
        "attacks": ["spoof", "key_exhaust", "insider"],
        "attack_start_s": 5.0,
        "attack_end_s": 15.0,
        "key_exhaust": {"rate_per_s": 2.0},
        "insider": {"rate_per_s": 0.5},
    }
    scen = lambda: ScenarioConfig(  # noqa: E731
        name="threat_det", seed=99, horizon_s=20, step_s=1.0, n_microgrids=4, params=dict(params)
    )

    def fingerprint(world: WorldState):
        return [
            (m.msg_id, m.src, m.dst, m.msg_type.value, m.attack_label,
             round(float(m.payload.get("forced_shed_frac", -1.0)), 4))
            for m in world.extra.get("messages", [])
        ]

    _, w1, _, _ = _run(scen(), steps=20)
    _, w2, _, _ = _run(scen(), steps=20)
    fp1, fp2 = fingerprint(w1), fingerprint(w2)
    assert fp1 == fp2, "non-deterministic message stream for identical seed"
    assert fp1, "determinism check produced no messages"
    # QBER trajectories must match too.
    assert w1.quantum.link_qber == w2.quantum.link_qber, "non-deterministic QBER perturbation"
    print(f"[determinism] identical {len(fp1)}-message stream + QBER for seed=99 OK")


# ---------------------------------------------------------------------------
# Test 4: link_fidelity tracks link_qber through perturbed ticks
# (fidelity must never be transiently stale)
# ---------------------------------------------------------------------------

def _check_fidelity_tracks_qber() -> None:
    from quam.quantum.analytic import NoiseModel, fidelity_from_qber

    n = 3
    base_qber = 0.01
    # A NON-default noise model on purpose: proves the refresh follows the
    # scenario's `quantum_noise_model` (shared with the quantum backends), not
    # a hard-coded depolarizing curve.
    noise_model = NoiseModel.DEPHASING
    scenario = ScenarioConfig(
        name="threat_fidelity",
        seed=7,
        horizon_s=30,
        step_s=1.0,
        n_microgrids=n,
        params={
            "attacks": ["key_exhaust"],
            "attack_start_s": 5.0,
            "attack_end_s": 25.0,
            "key_exhaust": {"rate_per_s": 4.0, "qber_delta_per_msg": 0.01, "qber_cap": 0.30},
            "quantum_noise_model": "dephasing",
        },
    )
    provider = AnalyticThreatProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))

    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    links = _seed_quantum_links(world, n, base_qber)
    # Publish fidelity as a quantum provider would (same conversion, same model).
    for lk in links:
        world.quantum.link_fidelity[lk] = fidelity_from_qber(base_qber, noise_model)
    fid_initial = dict(world.quantum.link_fidelity)

    for i in range(30):
        world.clock.t_s = i * scenario.step_s
        provider.step(world)
        # The pair must be coherent after EVERY threat step — that is the point
        # downstream providers (power/defense/metrics) read the world.
        for lk in links:
            expected = fidelity_from_qber(world.quantum.link_qber[lk], noise_model)
            assert abs(world.quantum.link_fidelity[lk] - expected) < 1e-12, (
                f"stale fidelity on {lk} @ t={world.clock.t_s}: "
                f"{world.quantum.link_fidelity[lk]} != {expected} "
                f"(qber={world.quantum.link_qber[lk]})"
            )

    # The attack must be VISIBLE in fidelity (not just coherent): every link the
    # flood perturbed ends below its pre-attack fidelity.
    dropped = [lk for lk in links
               if world.quantum.link_fidelity[lk] < fid_initial[lk] - 1e-9]
    perturbed = [lk for lk in links if world.quantum.link_qber[lk] > base_qber + 1e-9]
    assert perturbed, "key exhaustion perturbed no link (probe inert)"
    assert set(dropped) == set(perturbed), (
        f"fidelity drop does not match perturbed links: {dropped} vs {perturbed}"
    )
    print(
        f"[fidelity]    tracks QBER on every tick (dephasing curve); "
        f"dropped on {len(dropped)}/{len(links)} perturbed links OK"
    )


# ---------------------------------------------------------------------------

def main() -> None:
    _check_all_attacks()
    _check_noop()
    _check_determinism()
    _check_fidelity_tracks_qber()
    print("THREATS SELFTEST OK")


if __name__ == "__main__":
    main()
