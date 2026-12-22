"""Closed-loop self-test for the QuAM v2 defense subpackage.

Exercises the *closing move* — ``PolicyDefenseProvider.step`` reducing raw
``control_intent`` × per-message verdict × delivery into
``world.extra["accepted_control_intent"]``. This is the
seam that makes a *blocked* spoof diverge from an *allowed* one in EENS: power
reads ``accepted_control_intent``, so an omitted intent never actuates.

Each case drives one tick through the real provider / ``WorldState`` contract
(no threat/comms code — this package owns only ``quam/defenses``; we fabricate
the ``control_intent`` + ``delivered_messages`` blackboard entries the way the
threat and comms providers would):

  1. **block → omitted.** A large unjustified spoof (`0.75` forced shed into a
     healthy grid) under the ``hardened`` policy is blocked; assert its intent is
     **absent** from ``accepted_control_intent``.
  2. **allow + delivered → present.** The same spoof under ``none`` is allowed
     and delivered; assert its intent is **present** with the correct
     ``forced_shed_frac``.
  3. **in-flight (no decision) → not accepted.** An intent whose producing
     message is NOT in ``delivered_messages`` this tick (still traversing the
     stack) gets no verdict; assert it is **absent** from accepted.

Extra cases pin the edge-case + harm-window handling:

  4. **allow but dropped (never delivered) → omitted.** An allowed-in-principle
     intent whose message never appears in ``delivered_messages`` is not
     accepted (delivery is required, not just a passing verdict).
  5. **multiple messages → one mg → max forced_shed_frac.** Two allowed,
     delivered spoofs at the same victim keep the worst (max) shed.
  6. **persist then expire.** A one-shot delivery (threat records intent on a
     single tick) keeps the accepted forced-shed floor published for the full
     ``harm_duration_s`` WITHOUT re-delivery, then drops it once the window ends.
     This is the fix that turns a ~1-tick shed into a sustained one and opens the
     none-vs-hardened EENS gap.
  7. **refresh extends window.** A later accepted command for the same ``mg``
     refreshes/extends the effect window and keeps the max shed among active
     commands.

Run:  cd quam_v2 && python3 -m quam.defenses._selftest_closed_loop
"""
from __future__ import annotations

from typing import Dict, List

from quam.core.config import ScenarioConfig
from quam.core.interfaces import SimClock, WorldState
from quam.core.loop_keys import (
    ACCEPTED_CONTROL_INTENT,
    CONTROL_INTENT,
    DELIVERED_MESSAGES,
)
from quam.core.rng import derive_rng

from quam.comms.messages import Message, MsgType
from quam.defenses import PolicyDefenseProvider


VICTIM = "mg1"
ATTACKER = "mgX"          # forged, non-ACL source -> hardened blocks it
FORCED_SHED = 0.75


# ---------------------------------------------------------------------------
# Fabrication: the blackboard the threat + comms providers would publish
# ---------------------------------------------------------------------------

def _spoof_msg(
    msg_id: int,
    t_s: int,
    dst: str = VICTIM,
    shed: float = FORCED_SHED,
    harm_s: int = 45,
) -> Message:
    """A spoofed PRIORITY_ACTION: large unjustified emergency shed, forged src,
    no valid control signature / quantum token (so ``hardened`` authz blocks it,
    ``none`` lets it through) — mirrors the threat provider's spoof emission."""
    return Message(
        msg_id=msg_id,
        created_ms=t_s * 1000,
        src=ATTACKER,
        dst=dst,
        msg_type=MsgType.PRIORITY_ACTION,
        priority=2,
        deadline_ms=220,
        size_bytes=260,
        requires_auth=True,
        requires_anon=False,
        is_attack=True,
        attack_label="priority_spoof",
        delivered_ms=t_s * 1000,  # comms stamped it delivered this tick
        payload={
            "action": "shed_load_emergency",
            "forced_shed_frac": shed,
            "shed_frac_target": shed,
            "harm_duration_s": harm_s,
        },
    )


def _raw_intent(msg_id: int, shed: float = FORCED_SHED, harm_s: int = 45) -> dict:
    """The raw malicious ``control_intent`` entry the threat provider records,
    carrying the producing message's ``msg_id`` (attacks.py:231/439) and the
    command's ``harm_duration_s`` effect window."""
    return {
        "forced_shed_frac": shed,
        "harm_duration_s": harm_s,
        "attack_label": "priority_spoof",
        "src": ATTACKER,
        "msg_id": msg_id,
    }


def _fresh_world() -> WorldState:
    """A healthy grid at tick 0 (so the spoof is implausible under hardened)."""
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    world.grid.served_kw[VICTIM] = 100.0
    world.grid.shed_kw[VICTIM] = 0.0
    world.comms.control_quality[VICTIM] = 1.0
    world.grid.frequency_hz = 60.0
    return world


def _make_provider(strategy: str) -> PolicyDefenseProvider:
    scenario = ScenarioConfig(
        name=f"defcloseloop::{strategy}",
        seed=7,
        horizon_s=10,
        step_s=1,
        n_microgrids=3,
        params={"defense": strategy, "degraded_threshold": "moderate"},
    )
    provider = PolicyDefenseProvider()
    provider.setup(scenario, derive_rng(scenario.seed, provider.name))
    return provider


def _run_once(
    strategy: str,
    *,
    delivered: List[Message],
    control_intent: Dict[str, dict],
) -> Dict[str, dict]:
    """Drive a single tick and return the resulting accepted_control_intent."""
    provider = _make_provider(strategy)
    world = _fresh_world()
    world.extra[DELIVERED_MESSAGES] = delivered
    world.extra[CONTROL_INTENT] = control_intent
    provider.step(world)
    return dict(world.extra.get(ACCEPTED_CONTROL_INTENT, {}))


def _run_ticks(
    strategy: str,
    per_tick: List[Tuple[List[Message], Dict[str, dict]]],
) -> List[Dict[str, dict]]:
    """Drive a sequence of ticks against ONE persistent provider.

    ``per_tick[i]`` is ``(delivered_messages, control_intent)`` for tick ``i``
    (t_s = i, step_s = 1). Returns the accepted_control_intent overlay published
    at each tick — the reduction persists accepted commands across ticks from its
    own tracked state, so later ticks may carry an intent even with nothing
    delivered / no control_intent that tick.
    """
    provider = _make_provider(strategy)
    world = _fresh_world()
    out: List[Dict[str, dict]] = []
    for i, (delivered, ci) in enumerate(per_tick):
        world.clock.t_s = float(i)
        world.extra[DELIVERED_MESSAGES] = delivered
        world.extra[CONTROL_INTENT] = ci
        provider.step(world)
        out.append(dict(world.extra.get(ACCEPTED_CONTROL_INTENT, {})))
    return out


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------

def _case_block_omitted() -> None:
    """block → omitted."""
    mid = 101
    accepted = _run_once(
        "hardened",
        delivered=[_spoof_msg(mid, 0)],
        control_intent={VICTIM: _raw_intent(mid)},
    )
    assert VICTIM not in accepted, (
        f"blocked spoof must be OMITTED from accepted, got {accepted!r}"
    )
    print(f"[block]      victim omitted OK  (accepted={accepted!r})")


def _case_allow_present() -> None:
    """allow + delivered → present with correct forced_shed_frac."""
    mid = 202
    accepted = _run_once(
        "none",
        delivered=[_spoof_msg(mid, 0)],
        control_intent={VICTIM: _raw_intent(mid)},
    )
    assert VICTIM in accepted, f"allowed+delivered intent must be PRESENT, got {accepted!r}"
    got = float(accepted[VICTIM].get("forced_shed_frac", -1.0))
    assert abs(got - FORCED_SHED) < 1e-9, (
        f"forced_shed_frac mismatch: expected {FORCED_SHED}, got {got}"
    )
    # Accepted must be a COPY (mutating it must not touch the raw intent).
    assert accepted[VICTIM].get("msg_id") == mid
    print(f"[allow]      victim present forced_shed={got:.2f} OK")


def _case_inflight_absent() -> None:
    """in-flight (message not delivered this tick, no verdict) → not accepted."""
    mid = 303
    # Intent recorded, but the producing message is NOT in delivered_messages
    # this tick (still traversing the stack) -> no decision -> must not accept.
    accepted = _run_once(
        "none",
        delivered=[],  # nothing delivered -> no verdict for mid
        control_intent={VICTIM: _raw_intent(mid)},
    )
    assert VICTIM not in accepted, (
        f"in-flight intent (no verdict yet) must NOT be accepted, got {accepted!r}"
    )
    print(f"[in-flight]  victim absent OK  (accepted={accepted!r})")


def _case_allow_but_dropped() -> None:
    """allow-in-principle but message dropped/never delivered → omitted.

    Delivery is required in addition to a passing verdict: an intent whose
    message never lands is not accepted even under the permissive ``none`` policy.
    """
    mid = 404
    accepted = _run_once(
        "none",
        delivered=[],  # dropped: never delivered this tick
        control_intent={VICTIM: _raw_intent(mid)},
    )
    assert VICTIM not in accepted, (
        f"dropped (never-delivered) intent must be OMITTED, got {accepted!r}"
    )
    print(f"[dropped]    victim omitted OK  (accepted={accepted!r})")


def _case_multi_msg_max_shed() -> None:
    """multiple allowed+delivered messages → one mg → max forced_shed_frac.

    The raw ``control_intent`` blackboard is keyed by ``mg{i}`` (the threat
    provider's ``record_control_intent(victim, ...)`` holds one entry per victim
    per tick), so two raw intents cannot collide on a single ``mg`` through that
    dict — the max-merge branch is defensive. We exercise it directly by calling
    the reducer with a raw map that maps the same ``mg`` to the higher-shed
    intent while both messages carry an ``allow`` verdict + delivery, and assert
    the accepted value is the worst (max) shed among the delivered/allowed set.
    """
    from quam.comms.messages import ActionDecision

    lo, hi = 505, 506
    low_shed, high_shed = 0.40, 0.80

    provider = _make_provider("none")
    world = _fresh_world()
    world.clock.t_s = 0.0
    world.extra[DELIVERED_MESSAGES] = [
        _spoof_msg(lo, 0, shed=low_shed),
        _spoof_msg(hi, 0, shed=high_shed),
    ]
    world.extra[CONTROL_INTENT] = {VICTIM: _raw_intent(hi, shed=high_shed)}
    provider.step(world)  # both messages judged 'allow' + delivered

    # Reconstruct the per-tick decision map the way step() built it (both allow).
    dec_map: Dict[int, ActionDecision] = {}
    for m_id, dec in world.extra.get("defense_decisions", []):
        dec_map[m_id] = dec
    assert dec_map.get(lo) and dec_map[lo].decision == "allow"
    assert dec_map.get(hi) and dec_map[hi].decision == "allow"

    # Drive the max-merge branch explicitly: a raw-intent view whose ``.items()``
    # yields TWO entries for the same victim (low then high) — precisely what the
    # reducer must collapse to the worst shed. (order low->high forces the branch
    # that compares candidate vs an already-accepted lower-shed entry.)
    class _DupItems:
        def __init__(self, pairs):
            self._pairs = pairs

        def items(self):
            return list(self._pairs)

    world.extra[CONTROL_INTENT] = _DupItems([
        (VICTIM, _raw_intent(lo, shed=low_shed)),
        (VICTIM, _raw_intent(hi, shed=high_shed)),
    ])
    merged = provider._reduce_accepted_intent(world, dec_map, {lo, hi}, 0)
    assert VICTIM in merged, merged
    got = float(merged[VICTIM]["forced_shed_frac"])
    assert abs(got - high_shed) < 1e-9, f"max shed must win: expected {high_shed}, got {got}"

    # And symmetric: high-then-low order keeps the high one (branch not taken).
    world.extra[CONTROL_INTENT] = _DupItems([
        (VICTIM, _raw_intent(hi, shed=high_shed)),
        (VICTIM, _raw_intent(lo, shed=low_shed)),
    ])
    merged2 = provider._reduce_accepted_intent(world, dec_map, {lo, hi}, 0)
    assert abs(float(merged2[VICTIM]["forced_shed_frac"]) - high_shed) < 1e-9, merged2
    print(f"[multi]      max forced_shed={high_shed:.2f} wins OK")


def _case_persist_then_expire() -> None:
    """one-shot delivery → intent persists for harm_duration_s, then expires.

    Mirrors the real spoof: the threat provider records ``control_intent`` on ONE
    tick (its message is delivered once). The defense reduction must then keep the
    accepted forced-shed floor published for the full ``harm_duration_s`` WITHOUT
    re-delivery, and drop it once the window elapses. This is the fix that turns a
    ~1-tick shed into a sustained one, opening the none-vs-hardened EENS gap.
    """
    mid = 601
    harm_s = 5  # window [0 s, 5 s): active at t=0..4, expired at t>=5
    n_ticks = 8

    # Tick 0 delivers the spoof + records intent; every later tick delivers
    # NOTHING and carries no control_intent (exactly like the one-shot spoof).
    per_tick: List[Tuple[List[Message], Dict[str, dict]]] = []
    for t in range(n_ticks):
        if t == 0:
            per_tick.append((
                [_spoof_msg(mid, 0, shed=FORCED_SHED, harm_s=harm_s)],
                {VICTIM: _raw_intent(mid, shed=FORCED_SHED, harm_s=harm_s)},
            ))
        else:
            per_tick.append(([], {}))

    overlays = _run_ticks("none", per_tick)

    # Active (published) for t = 0..4 at the correct shed, with no re-delivery.
    for t in range(harm_s):
        assert VICTIM in overlays[t], (
            f"t={t}s: accepted intent must persist within the harm window, "
            f"got {overlays[t]!r}"
        )
        got = float(overlays[t][VICTIM]["forced_shed_frac"])
        assert abs(got - FORCED_SHED) < 1e-9, f"t={t}s: forced_shed={got}"
    # Expired for t >= 5 s (window is half-open [0, 5000) ms).
    for t in range(harm_s, n_ticks):
        assert VICTIM not in overlays[t], (
            f"t={t}s: accepted intent must have EXPIRED past the harm window, "
            f"got {overlays[t]!r}"
        )
    print(f"[persist]    active t=0..{harm_s - 1}s, expired t>={harm_s}s "
          f"(no re-delivery) OK")


def _case_refresh_extends_window() -> None:
    """a new accepted command for the same mg refreshes/extends the window and
    keeps the worst (max) shed among simultaneously-active commands."""
    first, second = 701, 702
    harm_s = 4
    n_ticks = 8
    lo_shed, hi_shed = 0.30, 0.75

    per_tick: List[Tuple[List[Message], Dict[str, dict]]] = []
    for t in range(n_ticks):
        if t == 0:
            per_tick.append((
                [_spoof_msg(first, 0, shed=lo_shed, harm_s=harm_s)],
                {VICTIM: _raw_intent(first, shed=lo_shed, harm_s=harm_s)},
            ))
        elif t == 2:
            # Re-acceptance at t=2 with a WORSE shed: window must extend to
            # [2, 6) and the published shed must jump to the max (0.75).
            per_tick.append((
                [_spoof_msg(second, 2, shed=hi_shed, harm_s=harm_s)],
                {VICTIM: _raw_intent(second, shed=hi_shed, harm_s=harm_s)},
            ))
        else:
            per_tick.append(([], {}))

    overlays = _run_ticks("none", per_tick)

    assert abs(float(overlays[0][VICTIM]["forced_shed_frac"]) - lo_shed) < 1e-9
    assert abs(float(overlays[1][VICTIM]["forced_shed_frac"]) - lo_shed) < 1e-9
    # From t=2 the worse shed wins and stays until the EXTENDED window [2,6) ends.
    for t in (2, 3, 4, 5):
        assert VICTIM in overlays[t], f"t={t}s should still be active, {overlays[t]!r}"
        assert abs(float(overlays[t][VICTIM]["forced_shed_frac"]) - hi_shed) < 1e-9, (
            f"t={t}s: max shed must win after refresh, got {overlays[t]!r}"
        )
    # First command alone would have expired at t=4; the refresh extended to t=6.
    for t in (6, 7):
        assert VICTIM not in overlays[t], (
            f"t={t}s: extended window [2,6) must have expired, got {overlays[t]!r}"
        )
    print(f"[refresh]    max shed after refresh, window extended to t=6s OK")


def main() -> None:
    _case_block_omitted()
    _case_allow_present()
    _case_inflight_absent()
    _case_allow_but_dropped()
    _case_multi_msg_max_shed()
    _case_persist_then_expire()
    _case_refresh_extends_window()
    print("OK: defense closed-loop self-test passed "
          "(block->omitted, allow->present, in-flight->absent, dropped->omitted, "
          "multi->max, persist->harm_window, refresh->extend)")


if __name__ == "__main__":
    main()
