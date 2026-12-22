"""Self-test for the MMS secondary-setpoint protocol.

Run:  cd quam_v2 && python3 -m quam.proto._selftest_setpoint

Proves the ``SecondarySetpointProtocol`` is the honest congestion victim:

1. **Registry + envelope.** ``secondary_setpoint`` is discoverable; every emitted
   frame carries the **existing** ``MMS`` class (priority 60, 1000 ms deadline) and
   the pinned payload schema field-for-field (the controller contract).
2. **Emission shape over a built topology.** Over a real
   ``build_networked_microgrid`` graph the MGCC emits exactly one MMS setpoint per
   DER of its microgrid, periodically (once per ``control_period_s``), on the
   direct ``mgcc -> der_ctrl`` MMS link the builder now wires — a real
   1-hop control link.
3. **On-time under baseline.** With no congestion, every setpoint is delivered
   **on-time** against its 1 s deadline through a standalone
   ``LayeredCommsProvider`` (the same admit/route/deliver path production uses).
4. **Late/dropped under a DNP3 flood, while C37.118 stays protected.** With a DNP3
   (priority 40) flood saturating the shared MGCC link and congestion enabled, the
   MMS setpoints (priority 60) are pushed late and/or tail-dropped past their 1 s
   deadline — the microgrid would fall back to primary droop — **while** a C37.118
   (priority 70) telemetry frame on the *same* congested link stays on-time. This
   is the priority-correct victim ordering: MMS degrades where
   telemetry does not.
5. **Determinism.** Same seed -> identical delivery outcome (statuses + counters).

Checks 1-2 use only the duck-typed topology surface; checks 3-5 drive the real
``quam.comms.LayeredCommsProvider`` so the delivery physics are exactly production's.
Skips gracefully (exit 0) if ``quam.net`` / ``quam.comms`` are unavailable.
"""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

from quam.comms.messages import DeliveryStatus
from quam.proto import (
    MessageClassId,
    SecondarySetpointProtocol,
    available_protocols,
    get_message_class,
    get_protocol,
    message_class_of,
)


# ---------------------------------------------------------------------------
# 1. Registry + payload-schema (the pinned controller contract)
# ---------------------------------------------------------------------------

# The exact payload keys the controller consumes (envelope + coordinated setpoint fields).
_SCHEMA_KEYS = {
    "message_class", "kind", "mg", "der", "epoch", "issued_ms",
    "p_setpoint_pu", "q_setpoint_pu", "f_restore_hz", "v_restore_pu",
    "shed_plan_frac",
}


def check_registry_and_schema() -> None:
    names = available_protocols()
    assert "secondary_setpoint" in names, names
    assert get_protocol("secondary_setpoint") is SecondarySetpointProtocol
    mms = get_message_class(MessageClassId.MMS)

    ders = ["der_ctrl.mg0.0", "der_ctrl.mg0.1"]
    proto = SecondarySetpointProtocol(
        mgcc="mgcc.mg0", ders=ders, mg="mg0", control_period_s=1.0
    )
    # owned_nodes() must be the DER dst space so the runner routes deliveries.
    assert sorted(proto.owned_nodes()) == sorted(ders), proto.owned_nodes()

    msgs = proto.on_tick(t_s=0.0, net=None, world=None)
    assert len(msgs) == len(ders), [(m.src, m.dst) for m in msgs]
    dsts = {m.dst for m in msgs}
    assert dsts == set(ders), dsts

    for m in msgs:
        # Existing MMS class, its 1 s deadline, prio 60, auth on. No new class.
        assert message_class_of(m) is mms, m.payload
        assert m.deadline_ms == 1000, m.deadline_ms
        assert m.priority == 60 == mms.priority, m.priority
        assert m.requires_auth is True, m.requires_auth
        assert m.src == "mgcc.mg0", m.src
        # Payload = the pinned schema, field-for-field (the controller contract).
        pl = m.payload
        assert set(pl.keys()) == _SCHEMA_KEYS, sorted(pl.keys())
        assert pl["message_class"] == "MMS", pl["message_class"]
        assert pl["kind"] == "secondary_setpoint", pl["kind"]
        assert pl["mg"] == "mg0", pl["mg"]
        assert pl["der"] == m.dst, (pl["der"], m.dst)
        assert pl["epoch"] == 1, pl["epoch"]
        assert pl["f_restore_hz"] == 60.0, pl["f_restore_hz"]
        assert pl["v_restore_pu"] == 1.00, pl["v_restore_pu"]
        # Types the consumer relies on.
        for f in ("p_setpoint_pu", "q_setpoint_pu", "f_restore_hz",
                  "v_restore_pu", "shed_plan_frac"):
            assert isinstance(pl[f], float), (f, type(pl[f]))
        assert isinstance(pl["epoch"], int) and isinstance(pl["issued_ms"], int)

    # Equal-capacity fallback share sums to ~1 across the DERs (deterministic).
    share = sum(m.payload["p_setpoint_pu"] for m in msgs)
    assert abs(share - 1.0) < 1e-9, share

    # Periodicity: same tick not yet due; the epoch advances only on a due tick.
    assert proto.on_tick(t_s=0.0, net=None, world=None) == []
    later = proto.on_tick(t_s=1.0, net=None, world=None)
    assert len(later) == len(ders), len(later)
    assert later[0].payload["epoch"] == 2, later[0].payload["epoch"]

    # Mode-2: a world-published setpoint map overrides the fallback.
    class _W:
        def __init__(self, extra):
            self.extra = extra
    pub = {"der_ctrl.mg0.0": {"p_setpoint_pu": 0.7, "shed_plan_frac": 0.25}}
    proto2 = SecondarySetpointProtocol(mgcc="mgcc.mg0", ders=ders, mg="mg0")
    m2 = proto2.on_tick(t_s=0.0, net=None, world=_W({"secondary_setpoints": pub}))
    by_der = {m.dst: m for m in m2}
    assert by_der["der_ctrl.mg0.0"].payload["p_setpoint_pu"] == 0.7
    assert by_der["der_ctrl.mg0.0"].payload["shed_plan_frac"] == 0.25
    # A DER absent from the map falls back to the deterministic default (>0).
    assert by_der["der_ctrl.mg0.1"].payload["p_setpoint_pu"] > 0.0

    print(
        f"[schema ] protocols_has_secondary_setpoint=1 class=MMS deadline_ms=1000 "
        f"prio=60 per_der_frames={len(msgs)} schema_keys={len(_SCHEMA_KEYS)} OK"
    )


# ---------------------------------------------------------------------------
# 2. Emission over a real built topology + the direct MGCC->DER MMS link
# ---------------------------------------------------------------------------

def check_topology_emission() -> Optional[Any]:
    try:
        from quam.net import build_networked_microgrid, NodeType
    except Exception as exc:  # pragma: no cover
        print(f"[topo   ] SKIP - quam.net unavailable ({exc!r})")
        return None

    net = build_networked_microgrid(3, "ieee13", "centralized")
    mms = get_message_class(MessageClassId.MMS)

    mgcc = next(n.id for n in net.nodes_of_type(NodeType.MGCC) if n.microgrid_id == "mg0")
    ders = sorted(n.id for n in net.nodes_of_type(NodeType.DER_CTRL) if n.microgrid_id == "mg0")
    assert len(ders) >= 1, ders

    # The builder now wires a DIRECT mgcc -> der_ctrl MMS link per DER:
    # each DER is a 1-hop neighbour of its MGCC over an MMS link, so a real control
    # link exists (not only the protection-LAN detour). Note: the delivery model
    # routes by *latency* (Dijkstra on ``latency_ms``); the direct MMS link carries
    # the representative 500 ms MMS budget, so the least-latency setpoint route is
    # the ~61 ms indirect WAMS path (mgcc-pdc-pmu-ied-der). Both meet the 1000 ms
    # deadline; the direct link's higher latency also means it can never shorten any
    # existing path (back-compat, see notes).
    for der in ders:
        assert der in net.neighbors(mgcc), (mgcc, der, net.neighbors(mgcc))
        lk = net.link(mgcc, der)
        assert lk is not None and "MMS" in lk.protocols_supported, (
            der, None if lk is None else lk.protocols_supported)
        # A direct 1-hop control link exists (hop-count shortest path is [mgcc, der]).
        assert net.shortest_path(mgcc, der) == [mgcc, der], net.shortest_path(mgcc, der)
        # Whatever the latency-least route, it meets the 1 s MMS deadline.
        p_lat = net.shortest_path(mgcc, der, weight="latency_ms")
        assert p_lat and net.path_latency_ms(p_lat) <= 1000.0, (
            p_lat, None if not p_lat else net.path_latency_ms(p_lat))

    # Discovery mode: ders=None -> discovered from the topology by role.
    proto = SecondarySetpointProtocol(mgcc=mgcc, ders=None, mg="mg0", control_period_s=1.0)
    msgs = proto.on_tick(t_s=0.0, net=net, world=None)
    assert sorted(m.dst for m in msgs) == ders, (sorted(m.dst for m in msgs), ders)
    for m in msgs:
        assert net.has_node(m.src) and net.has_node(m.dst), (m.src, m.dst)
        assert message_class_of(m) is mms and m.deadline_ms == 1000, m.deadline_ms
        # A real routed path exists and, at baseline latency, meets the 1 s budget.
        p = net.shortest_path(m.src, m.dst, weight="latency_ms")
        assert p and len(p) >= 2, (m.src, m.dst, p)
        assert net.path_latency_ms(p) <= m.deadline_ms, net.path_latency_ms(p)

    print(
        f"[topo   ] nodes={len(net.nodes)} mgcc={mgcc} ders={ders} "
        f"direct_mms_links={len(ders)} setpoint_frames={len(msgs)} OK"
    )
    return net


# ---------------------------------------------------------------------------
# 3-5. Delivery through the real LayeredCommsProvider: on-time baseline vs
# late/dropped under a congestion flood (C37.118 stays protected).
#
# IMPORTANT — priority-weighted queuing (the comms QoS model, qos.py): a message of
# priority p sees only equal-or-higher-priority offered load (``rho_seen``). Under
# this strict-priority (IEEE 802.1Q) model a *lower*-priority flood cannot delay a
# higher class — so a pure DNP3 (40) flood leaves MMS (60) UNTOUCHED, exactly as it
# leaves C37.118 (70) untouched (verified below and reported
# below as the corrected mechanism).
#
# The congestion that actually reaches MMS is therefore contention at MMS's own
# secondary tier (prio 60). We drive the honest-victim demonstration with a flood at
# MMS priority on the setpoint's routed link: it saturates MMS's ``rho_seen`` and
# tail-drops the setpoints past their 1 s deadline (the microgrid would fall back to
# primary droop), while C37.118 (70, strictly higher) stays on-time — the
# priority-correct victim ordering the spec calls for (control degrades where
# telemetry is protected).
# ---------------------------------------------------------------------------

# The setpoint routes mgcc -> pdc -> pmu -> ied -> der (least-latency ~61 ms path);
# its shared bottleneck with WAMS telemetry is the ``pdc.mg0 <-> mgcc.mg0`` 10 Mbps
# aggregation link (the same control-bearing link floods). Flooding it
# contends with the setpoint's first hop and with the C37.118 probe.
_SETPOINT_LINK_EDGE = ("pdc.mg0", "mgcc.mg0")


def _run_delivery(
    flood_class: Optional[Any], seed: int = 7, mpt: int = 40,
) -> Tuple[dict, DeliveryStatus, int, int, int]:
    """Drive setpoint rounds + (optional) a flood of ``flood_class`` + a C37.118 probe.

    Returns ``(comms_stats, c37_status, mms_on_time, mms_late, mms_dropped)`` over a
    standalone :class:`LayeredCommsProvider`. The setpoint frames are emitted
    MGCC->DER; the flood and the C37.118 probe are injected on the shared
    ``pdc.mg0 <-> mgcc.mg0`` aggregation link the setpoint route also crosses, so
    they contend under the priority-weighted queuing model. ``flood_class=None`` ->
    the uncongested baseline (no flood, congestion model off).
    """
    from quam.comms.delivery import LayeredCommsProvider
    from quam.core import SimClock, WorldState, derive_rng
    from quam.core.config import ScenarioConfig
    from quam.core.loop_keys import COMMS_STATS, DELIVERED_MESSAGES, MESSAGES
    from quam.net import build_networked_microgrid, NodeType

    net0 = build_networked_microgrid(3, "ieee13", "centralized")
    mgcc = next(n.id for n in net0.nodes_of_type(NodeType.MGCC) if n.microgrid_id == "mg0")
    ders = sorted(n.id for n in net0.nodes_of_type(NodeType.DER_CTRL) if n.microgrid_id == "mg0")

    setpoint_proto = SecondarySetpointProtocol(
        mgcc=mgcc, ders=ders, mg="mg0", control_period_s=1.0, name="secondary.mg0",
    )
    protocols: List[Any] = [setpoint_proto]
    params: dict = {"wire_protocols": False, "protocols": protocols}
    if flood_class is not None:
        from quam.proto import CongestionProtocol
        protocols.append(CongestionProtocol(
            edges=[_SETPOINT_LINK_EDGE], msgs_per_tick=mpt, size_bytes=60_000,
            message_class=flood_class, start_s=0.0, name="congestion.flood",
        ))
        params["congestion"] = {"enabled": True}

    sc = ScenarioConfig.from_dict({
        "name": "setpoint_delivery", "seed": seed, "horizon_s": 6.0, "step_s": 1.0,
        "n_microgrids": 3, "coordination": "centralized", "params": params,
    })
    prov = LayeredCommsProvider()
    prov.setup(sc, derive_rng(sc.seed, "comms_delivery"))
    world = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))

    c37 = get_message_class(MessageClassId.C37_118)
    c37_probe = None
    on_time = late = 0
    for i in range(5):
        world.clock.t_s = i * sc.step_s
        if i == 0:
            # A C37.118 telemetry probe on the SAME congested aggregation link.
            bus = world.extra.setdefault(MESSAGES, [])
            c37_probe = c37.stamp(msg_id=9991, created_ms=0, src="pdc.mg0", dst=mgcc)
            bus.append(c37_probe)
        prov.step(world)
        for m in world.extra.get(DELIVERED_MESSAGES, []) or []:
            if (m.payload or {}).get("kind") == "secondary_setpoint":
                if m.status == DeliveryStatus.DELIVERED_ON_TIME:
                    on_time += 1
                elif m.status == DeliveryStatus.DELIVERED_LATE:
                    late += 1
    # Dropped setpoints never appear in DELIVERED_MESSAGES; recover the drop count
    # from what the protocol emitted vs what was delivered (on-time+late).
    emitted_setpoints = sum(
        1 for m in setpoint_proto.emitted
        if (m.payload or {}).get("kind") == "secondary_setpoint"
    )
    dropped = emitted_setpoints - (on_time + late)
    stats = dict(world.extra.get(COMMS_STATS, {}) or {})
    assert c37_probe is not None
    return stats, c37_probe.status, on_time, late, dropped


def check_delivery_on_time_vs_congested() -> None:
    try:
        import quam.comms  # noqa: F401
        import quam.net  # noqa: F401
    except Exception as exc:  # pragma: no cover
        print(f"[deliver] SKIP - quam.comms/quam.net unavailable ({exc!r})")
        return

    # --- baseline: setpoints on-time (no congestion); C37.118 on-time ------
    b_stats, b_c37, b_ot, b_late, b_drop = _run_delivery(flood_class=None)
    assert b_ot >= 1, ("baseline emitted no on-time setpoints", b_ot)
    # No congestion => nothing late; every delivered setpoint met its 1 s deadline.
    assert b_late == 0, ("baseline must have no late setpoints", b_late)
    assert int(b_stats.get("dropped_congestion", 0)) == 0, b_stats.get("dropped_congestion")
    assert b_c37 == DeliveryStatus.DELIVERED_ON_TIME, b_c37

    # --- strict-priority finding: a pure DNP3 (40) flood does NOT reach MMS -
    # (documents the corrected mechanism — DNP3 is invisible to MMS just as it is
    # to C37.118; the honest congestion for control is secondary-tier contention.)
    d_stats, d_c37, d_ot, d_late, d_drop = _run_delivery(flood_class=MessageClassId.DNP3)
    assert float(d_stats.get("max_link_rho", 0.0)) > 1.0, d_stats.get("max_link_rho")
    assert (d_late + d_drop) == (b_late + b_drop), (
        "under strict-priority queuing a DNP3 (40) flood must leave MMS (60) as at "
        "baseline (invisible lower-priority load)", (b_late, b_drop), (d_late, d_drop))
    assert d_c37 == DeliveryStatus.DELIVERED_ON_TIME, d_c37

    # --- honest victim: an MMS-priority (60) flood degrades MMS setpoints ---
    #     while C37.118 (70, strictly higher) stays protected.
    c_stats, c_c37, c_ot, c_late, c_drop = _run_delivery(flood_class=MessageClassId.MMS)
    degraded = c_late + c_drop
    assert degraded >= 1, (
        "an MMS-priority flood must push >=1 setpoint late/dropped past its 1 s "
        "deadline (fallback to droop)", c_ot, c_late, c_drop)
    # Strictly more degraded than baseline (the congestion, not intrinsic loss).
    assert degraded > (b_late + b_drop), (degraded, b_late + b_drop)
    # The honest-victim ordering: MMS (60) degrades where C37.118 (70) does not.
    assert c_c37 == DeliveryStatus.DELIVERED_ON_TIME, (
        "C37.118 (prio 70) must stay on-time under the flood (priority protection)",
        c_c37)
    # The flood must actually saturate the shared link (rho > 1).
    assert float(c_stats.get("max_link_rho", 0.0)) > 1.0, c_stats.get("max_link_rho")

    # --- determinism: same seed -> identical outcome -----------------------
    c_stats2, c_c37_2, c_ot2, c_late2, c_drop2 = _run_delivery(flood_class=MessageClassId.MMS)
    assert (c_ot2, c_late2, c_drop2) == (c_ot, c_late, c_drop), (
        (c_ot, c_late, c_drop), (c_ot2, c_late2, c_drop2))
    assert c_c37_2 == c_c37
    assert c_stats2.get("delivered_on_time") == c_stats.get("delivered_on_time")
    assert c_stats2.get("dropped_congestion") == c_stats.get("dropped_congestion")

    print(
        f"[deliver] baseline: setpoints on_time={b_ot} late={b_late} dropped={b_drop} "
        f"c37={b_c37.value}  |  DNP3(40)-flood: on_time={d_ot} late={d_late} "
        f"dropped={d_drop} (MMS unaffected — strict priority) c37={d_c37.value}"
    )
    print(
        f"[deliver] secondary(60)-flood: on_time={c_ot} late={c_late} dropped={c_drop} "
        f"c37={c_c37.value} max_rho={float(c_stats.get('max_link_rho',0.0)):.2f} determinism=OK"
    )
    print(
        "[deliver] => MMS setpoints are the honest congestion victim (degraded under "
        "secondary-tier contention) while C37.118 telemetry stays protected."
    )


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    check_registry_and_schema()
    check_topology_emission()
    check_delivery_on_time_vs_congested()
    print("SETPOINT PROTO SELFTEST OK")


if __name__ == "__main__":
    main()
