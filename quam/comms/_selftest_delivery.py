"""Self-test for the layered comms delivery model + protocol runner.

Run:  cd quam_v2 && python3 -m quam.comms._selftest_delivery

Builds a 3-MG ``build_networked_microgrid`` topology behind a
:class:`~quam.comms.delivery.LayeredCommsProvider` and asserts the design's
acceptance points:

  1. **On-time delivery** — the default-wired ``c37118_telemetry`` protocol
     streams PMU -> PDC -> MGCC each tick; those C37.118 frames (100 ms budget,
     ~60 ms path) deliver **on time** (``comms_stats.delivered_on_time >= 1``,
     ``delivered_late == 0``) on the healthy baseline.
  2. **Late / dropped on a high-QBER path** — a message routed over an
     inter-MGCC ``QUANTUM_CHANNEL`` hop with an inflated base QBER accrues a
     key-agreement wait that pushes it past its class deadline -> classified
     ``delivered_late`` (or dropped), while the healthy baseline stays on-time.
  3. **Bus discipline** — ``world.extra[MESSAGES]`` is **cleared** after the
     admit pass each tick (the layered provider absorbs ``BusResetProvider``),
     and ``world.extra[DELIVERED_MESSAGES]`` is populated with the tick's
     delivered set.
  4. **Determinism** — the same seed yields **identical** ``comms_stats`` across
     two independent runs.

additions — per-class QoS depth:

  5. **Baseline QoS inert** — with the default (no jitter, no congestion) the new
     ``comms_stats`` QoS counters are all zero and every delivered message records
     ``net_path`` (the routed node list the privacy observer consumes) plus zero ``jitter_ms`` /
     ``queue_delay_ms``.
  6. **Jitter determinism** — enabling jitter draws from the ``comms_jitter``
     substream: the same seed yields identical realized ``jitter_ms`` totals; a
     different seed differs; the baseline (jitter off) is exactly zero.
  7. **Congestion monotonicity** — raising a ``CongestionProtocol``'s
     ``msgs_per_tick`` raises peak per-link utilization and the congestion
     tail-drop count (both zero when inert).
  8. **Priority protection** — under a low-priority (DNP3) flood on a shared link,
     high-priority (MMS) traffic on that same link is delivered while the
     low-priority traffic is congestion-dropped — the strict-priority-queuing
     behaviour (a flood degrades bulk control but not protection).

Pure Python; exercises the ``quam.net`` / ``quam.proto`` packages.
"""
from __future__ import annotations

import subprocess
import sys
from typing import List

from quam.core import ScenarioConfig, SimClock, WorldState, derive_rng
from quam.core.loop_keys import COMMS_STATS, DELIVERED_MESSAGES, MESSAGES, mgcc_node
from quam.comms.delivery import LayeredCommsProvider
from quam.comms.messages import DeliveryStatus, Message
from quam.proto import CongestionProtocol, get_message_class


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _make_provider(scenario: ScenarioConfig) -> LayeredCommsProvider:
    p = LayeredCommsProvider()
    p.setup(scenario, derive_rng(scenario.seed, "comms_delivery"))
    return p


def _run(scenario: ScenarioConfig, steps: int, seed_msgs=None) -> WorldState:
    """Run ``steps`` ticks; optionally inject scenario messages at a given tick.

    ``seed_msgs`` is an optional ``{tick_index: [Message, ...]}`` map appended to
    ``world.extra[MESSAGES]`` *before* the provider's step at that tick (the same
    seam the threat provider uses).
    """
    p = _make_provider(scenario)
    world = WorldState(clock=SimClock(t_s=0.0, step_s=scenario.step_s))
    for i in range(steps):
        world.clock.t_s = i * scenario.step_s
        if seed_msgs and i in seed_msgs:
            world.extra.setdefault(MESSAGES, []).extend(seed_msgs[i])
        p.step(world)
    return world


# ---------------------------------------------------------------------------
# checks
# ---------------------------------------------------------------------------

def check_on_time_c37118() -> None:
    """Default-wired C37.118 telemetry delivers on time over the real topology."""
    sc = ScenarioConfig(
        name="delivery_ontime", seed=7, horizon_s=10, step_s=1.0,
        n_microgrids=3, coordination="consensus",
    )
    p = _make_provider(sc)
    assert p.runner.protocols, "expected default-wired c37118 protocols"

    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    delivered_seen = 0
    bus_after_admit: List[int] = []
    for i in range(6):
        world.clock.t_s = i * 1.0
        p.step(world)
        # bus cleared after admit (may hold follow-ons, but C37.118 has none)
        bus_after_admit.append(len(world.extra.get(MESSAGES, [])))
        delivered_seen += len(world.extra[DELIVERED_MESSAGES])

    stats = world.extra[COMMS_STATS]
    assert stats["delivered_on_time"] >= 1, ("no on-time deliveries", stats)
    assert stats["delivered_late"] == 0, ("healthy baseline should have no late", stats)
    assert stats["dropped_loss"] == 0 or stats["dropped_loss"] < stats["delivered_on_time"], stats
    assert delivered_seen >= 1, "delivered_messages never populated"
    # bus must be empty after each admit pass (C37.118 emits no follow-ons)
    assert all(n == 0 for n in bus_after_admit), ("bus not cleared", bus_after_admit)
    print(
        f"[on-time     ] c37118 protocols={len(p.runner.protocols)} "
        f"on_time={stats['delivered_on_time']} late={stats['delivered_late']} "
        f"dropped={stats['dropped_loss']} (bus_after_admit={set(bus_after_admit)})"
    )


def check_late_or_dropped_high_qber() -> None:
    """A C37.118-class message on a high-QBER quantum hop is late (or dropped)."""
    # Baseline (healthy): same message, no QBER inflation -> on time.
    def _probe(base_qber: float) -> dict:
        sc = ScenarioConfig(
            name="delivery_qber", seed=7, horizon_s=10, step_s=1.0,
            n_microgrids=3, coordination="consensus",
            params={"quantum_base_qber": base_qber, "wire_protocols": False},
        )
        # C37.118 (100 ms budget) forced across the inter-MGCC QUANTUM_CHANNEL hop
        # by addressing mgcc.mg0 -> mgcc.mg1 (a quantum peer link).
        mc = get_message_class("C37_118")
        msg = mc.stamp(msg_id=1, created_ms=0, src=mgcc_node("mg0"), dst=mgcc_node("mg1"))
        world = _run(sc, steps=4, seed_msgs={0: [msg]})
        return {"msg": msg, "stats": world.extra[COMMS_STATS]}

    healthy = _probe(0.0)
    high = _probe(0.06)  # 8000 * (0.06 - 0.01) = 400 ms key-wait >> 100 ms budget

    h_stats = healthy["stats"]
    q_stats = high["stats"]
    # Healthy baseline: the message is on time, nothing late.
    assert h_stats["delivered_late"] == 0, ("healthy late != 0", h_stats)
    assert healthy["msg"].status == DeliveryStatus.DELIVERED_ON_TIME, healthy["msg"].status
    # High-QBER probe: at least one late or dropped.
    assert (q_stats["delivered_late"] + q_stats["dropped_loss"]) >= 1, (
        "high-QBER probe produced no late/dropped", q_stats
    )
    assert high["msg"].status in (
        DeliveryStatus.DELIVERED_LATE, DeliveryStatus.DROPPED_LOSS,
    ), high["msg"].status
    print(
        f"[late/drop    ] healthy: status={healthy['msg'].status.value} "
        f"lat={healthy['msg'].total_latency_ms}ms | "
        f"high-qber: status={high['msg'].status.value} "
        f"lat={high['msg'].total_latency_ms}ms key_wait={high['msg'].key_wait_ms}ms "
        f"(late+dropped={q_stats['delivered_late'] + q_stats['dropped_loss']})"
    )


def check_bus_cleared_and_delivered_populated() -> None:
    """MESSAGES cleared post-admit; DELIVERED_MESSAGES populated with the tick set."""
    sc = ScenarioConfig(
        name="delivery_bus", seed=3, horizon_s=6, step_s=1.0,
        n_microgrids=3, coordination="consensus",
        params={"wire_protocols": False},
    )
    p = _make_provider(sc)
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))

    # Inject two PMU->PDC C37.118 messages this tick.
    mc = get_message_class("C37_118")
    injected = [
        mc.stamp(msg_id=10, created_ms=0, src="pmu.mg0.0", dst="pdc.mg0"),
        mc.stamp(msg_id=11, created_ms=0, src="pmu.mg0.1", dst="pdc.mg0"),
    ]
    world.extra[MESSAGES] = list(injected)

    # Tick 0: admit -> bus cleared; nothing delivered yet (sub-step, next tick).
    world.clock.t_s = 0.0
    p.step(world)
    assert world.extra[MESSAGES] == [], ("bus not cleared after admit", world.extra[MESSAGES])
    assert DELIVERED_MESSAGES in world.extra, "delivered_messages key missing"
    assert world.extra[DELIVERED_MESSAGES] == [], "nothing should deliver on the emit tick"
    assert len(p.inflight) == 2, ("both messages should be inflight", len(p.inflight))

    # Tick 1: the two admitted messages deliver.
    world.clock.t_s = 1.0
    p.step(world)
    delivered = world.extra[DELIVERED_MESSAGES]
    assert len(delivered) == 2, ("expected 2 delivered", len(delivered))
    assert {m.msg_id for m in delivered} == {10, 11}, {m.msg_id for m in delivered}
    assert all(m.status == DeliveryStatus.DELIVERED_ON_TIME for m in delivered), (
        [m.status for m in delivered]
    )
    assert world.extra[MESSAGES] == [], "bus should stay empty (no follow-ons)"
    print(
        f"[bus/deliver  ] injected=2 inflight_after_admit=2 delivered_next_tick="
        f"{sorted(m.msg_id for m in delivered)} bus_empty=True"
    )


def check_determinism() -> None:
    """Same seed -> identical comms_stats across two independent runs."""
    def _stats(seed: int) -> dict:
        sc = ScenarioConfig(
            name="delivery_det", seed=seed, horizon_s=8, step_s=1.0,
            n_microgrids=3, coordination="consensus",
        )
        # add a lossy quantum-hop message stream so the loss RNG actually fires
        mc = get_message_class("C37_118")
        seed_msgs = {
            k: [mc.stamp(msg_id=100 + k, created_ms=k * 1000, src=mgcc_node("mg0"), dst=mgcc_node("mg2"))]
            for k in range(5)
        }
        world = _run(sc, steps=8, seed_msgs=seed_msgs)
        return dict(world.extra[COMMS_STATS])

    a = _stats(11)
    b = _stats(11)
    c = _stats(12)
    assert a == b, ("determinism broken: same seed differs", a, b)
    print(f"[determinism  ] seed11=={a} (run2 identical); seed12={c}")


def check_qos_baseline_inert_and_net_path() -> None:
    """Default QoS is inert; every delivered message records ``net_path``."""
    sc = ScenarioConfig(
        name="qos_baseline", seed=7, horizon_s=10, step_s=1.0,
        n_microgrids=3, coordination="consensus",
        params={"wire_protocols": False},
    )
    mc = get_message_class("C37_118")
    # Two messages: one intra-MG (pmu->pdc), one over the inter-MGCC quantum hop.
    seed_msgs = {
        0: [
            mc.stamp(msg_id=1, created_ms=0, src="pmu.mg0.0", dst="pdc.mg0"),
            mc.stamp(msg_id=2, created_ms=0, src=mgcc_node("mg0"), dst=mgcc_node("mg1")),
        ]
    }
    world = _run(sc, steps=3, seed_msgs=seed_msgs)
    stats = world.extra[COMMS_STATS]
    # New QoS counters all inert on the baseline.
    for k in ("dropped_congestion", "delivered_late_congestion",
              "mean_queue_delay_ms", "mean_jitter_ms", "max_link_rho"):
        assert stats[k] == 0 or stats[k] == 0.0, ("baseline QoS counter non-zero", k, stats[k])
    # Both messages delivered and carry net_path + zero jitter/queue.
    for m in seed_msgs[0]:
        assert m.status == DeliveryStatus.DELIVERED_ON_TIME, (m.msg_id, m.status)
        path = m.payload.get("net_path")
        assert isinstance(path, list) and len(path) >= 2, ("net_path missing/short", m.msg_id, path)
        assert path[0] != path[-1], ("net_path endpoints equal", path)
        assert m.payload.get("jitter_ms", 0.0) == 0.0, ("baseline jitter != 0", m.msg_id)
        assert m.payload.get("queue_delay_ms", 0.0) == 0.0, ("baseline queue != 0", m.msg_id)
        assert m.payload.get("max_link_rho", 0.0) == 0.0, ("baseline rho != 0", m.msg_id)
    print(
        f"[qos-inert    ] baseline QoS counters zero; net_path recorded "
        f"(e.g. {seed_msgs[0][1].payload['net_path']})"
    )


def check_jitter_determinism() -> None:
    """Jitter is deterministic per seed, off-by-default, seed-sensitive."""
    def _jitters(enabled, seed: int) -> List[float]:
        sc = ScenarioConfig(
            name="qos_jitter", seed=seed, horizon_s=10, step_s=1.0,
            n_microgrids=3, coordination="consensus",
            params={"wire_protocols": False, "jitter": enabled},
        )
        p = _make_provider(sc)
        world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
        mc = get_message_class("C37_118")
        msgs = {}
        for i in range(6):
            world.clock.t_s = i * 1.0
            if i < 3:
                m = mc.stamp(msg_id=i, created_ms=i * 1000,
                             src=mgcc_node("mg0"), dst=mgcc_node("mg2"))
                msgs[i] = m
                world.extra.setdefault(MESSAGES, []).append(m)
            p.step(world)
        return [round(m.payload.get("jitter_ms", 0.0), 6) for m in msgs.values()]

    off = _jitters(False, 7)
    a = _jitters(True, 7)
    b = _jitters(True, 7)
    c = _jitters(True, 9)
    assert all(x == 0.0 for x in off), ("jitter off should be zero", off)
    assert any(x > 0.0 for x in a), ("jitter on should be > 0 on a WAN path", a)
    assert a == b, ("jitter not deterministic per seed", a, b)
    assert a != c, ("jitter should differ across seeds", a, c)
    print(f"[jitter-det   ] off={off} on(seed7)={a} (run2 identical) seed9={c}")


def check_congestion_monotonicity() -> None:
    """More offered load -> higher rho and more congestion tail-drop."""
    def _run_flood(msgs_per_tick: int) -> dict:
        cong = CongestionProtocol(
            edges=[("derms", mgcc_node("mg0"))],
            msgs_per_tick=msgs_per_tick, size_bytes=20_000, start_s=0.0,
        )
        sc = ScenarioConfig(
            name="qos_cong", seed=5, horizon_s=15, step_s=1.0,
            n_microgrids=4, coordination="centralized",
            params={
                "wire_protocols": False,
                "protocols": [cong],
                "congestion": {"enabled": True},
            },
        )
        world = _run(sc, steps=12)
        return dict(world.extra[COMMS_STATS])

    inert = _run_flood(0)     # emitter present but inert
    light = _run_flood(20)
    heavy = _run_flood(120)

    assert inert["max_link_rho"] == 0.0, ("inert flood produced load", inert)
    assert inert["dropped_congestion"] == 0, ("inert flood dropped", inert)
    assert heavy["max_link_rho"] > light["max_link_rho"] > 0.0, (
        "utilization not monotone in offered load", light, heavy
    )
    assert heavy["dropped_congestion"] >= light["dropped_congestion"], (
        "tail-drop not monotone in offered load", light, heavy
    )
    assert heavy["dropped_congestion"] >= 1, ("heavy flood dropped nothing", heavy)
    print(
        f"[cong-mono    ] rho inert=0 light={light['max_link_rho']:.2f} "
        f"heavy={heavy['max_link_rho']:.2f}; dropped_cong light="
        f"{light['dropped_congestion']} heavy={heavy['dropped_congestion']}"
    )


def check_priority_protection() -> None:
    """A low-priority flood drops bulk traffic but not high-priority.

    Floods the ``derms <-> mgcc.mg0`` link with low-priority DNP3 bulk. On that
    same link we probe with high-priority MMS (priority 60) and same-priority
    DNP3 (priority 40) control frames. Under the priority-weighted queuing model
    the MMS frames (seeing ~only their own tiny load) are delivered while the
    DNP3 frames (seeing the full flood) are congestion-dropped.
    """
    cong = CongestionProtocol(
        edges=[("derms", mgcc_node("mg0"))],
        msgs_per_tick=100, size_bytes=20_000, start_s=0.0,
    )
    sc = ScenarioConfig(
        name="qos_prio", seed=5, horizon_s=30, step_s=1.0,
        n_microgrids=4, coordination="centralized",
        params={
            "wire_protocols": False,
            "protocols": [cong],
            "congestion": {"enabled": True},
        },
    )
    p = _make_provider(sc)
    world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
    mms = get_message_class("MMS")     # priority 60 (> flood)
    dnp3 = get_message_class("DNP3")   # priority 40 (== flood)
    hi: List[Message] = []
    lo: List[Message] = []
    for i in range(25):
        world.clock.t_s = i * 1.0
        if 1 <= i <= 12:
            for k in range(10):
                m = mms.stamp(msg_id=100000 + i * 100 + k, created_ms=i * 1000,
                              src="derms", dst=mgcc_node("mg0"))
                d = dnp3.stamp(msg_id=200000 + i * 100 + k, created_ms=i * 1000,
                               src="derms", dst=mgcc_node("mg0"))
                hi.append(m)
                lo.append(d)
                world.extra.setdefault(MESSAGES, []).extend([m, d])
        p.step(world)

    def _dropped_cong(msgs: List[Message]) -> int:
        return sum(1 for m in msgs
                   if m.status == DeliveryStatus.DROPPED_LOSS and m.drop_reason == "congestion")

    hi_drop = _dropped_cong(hi)
    lo_drop = _dropped_cong(lo)
    hi_deliv = sum(1 for m in hi if m.delivered_ms is not None)
    lo_deliv = sum(1 for m in lo if m.delivered_ms is not None)

    assert hi_drop == 0, ("high-priority traffic was congestion-dropped", hi_drop)
    assert lo_drop >= 1, ("low-priority flood victim not dropped -> priority model inert", lo_drop)
    assert hi_deliv > lo_deliv, ("high-priority did not out-deliver low-priority", hi_deliv, lo_deliv)
    print(
        f"[prio-protect ] hi(MMS=60) delivered={hi_deliv} cong_dropped={hi_drop} | "
        f"lo(DNP3=40) delivered={lo_deliv} cong_dropped={lo_drop}"
    )


def check_no_import_cycle() -> None:
    """Both import orders must succeed (regression guard against an import cycle).

    ``quam.proto`` imports ``quam.comms.messages`` at load, and
    ``quam.comms.__init__`` re-exports ``LayeredCommsProvider`` from
    ``delivery.py``; if ``delivery.py`` imported ``quam.proto`` eagerly, importing
    ``quam.proto`` **first** would form a cycle and crash. The fix makes
    ``delivery.py``'s proto imports lazy. This guard runs each import order in a
    **fresh** interpreter (a subprocess — this process already has both packages
    loaded, so an in-process import would not exercise the ordering).
    """
    for order in ("import quam.proto, quam.comms",
                  "import quam.comms, quam.proto"):
        proc = subprocess.run(
            [sys.executable, "-c", order],
            capture_output=True, text=True,
        )
        assert proc.returncode == 0, (
            f"import order failed: {order!r}\n{proc.stderr.strip()}"
        )
    print("[no-cycle     ] proto-first and comms-first both import cleanly")


def main() -> None:
    check_no_import_cycle()
    check_on_time_c37118()
    check_late_or_dropped_high_qber()
    check_bus_cleared_and_delivered_populated()
    check_determinism()
    # per-class QoS depth.
    check_qos_baseline_inert_and_net_path()
    check_jitter_determinism()
    check_congestion_monotonicity()
    check_priority_protection()
    print("COMMS DELIVERY SELFTEST OK")


if __name__ == "__main__":
    main()
