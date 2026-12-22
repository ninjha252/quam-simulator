"""Self-test for the QuAM v2 protocol subpackage.

Run:  cd quam_v2 && python3 -m quam.proto._selftest

Checks
------
1. **Latency budgets** — every message class's ``max_latency_ms`` (and tier /
   multicast / auth) matches ``docs/NETWORK_ARCHITECTURE.md`` §2 exactly, plus
   the invariant that budgets grow monotonically across the tier order
   primary < secondary < tertiary.
2. **Registry** — the two example protocols are discoverable by name.
3. **Periodic protocol** — ``C37118TelemetryProtocol`` run over a tiny inline
   stub graph emits PMU->PDC->MGCC messages that all carry the ``C37_118`` class
   and its 100 ms deadline; a simulated delivery over the stub path is on time.
4. **Event-driven protocol** — ``GooseTripProtocol`` self-trips (scheduled) and
   reacts (``on_message``), multicasting GOOSE trips carrying the ``GOOSE`` class
   and its 3 ms deadline to every peer IED; a simulated 1-hop delivery is on time
   while an over-budget hop is correctly flagged late.
5. **Cross-package net×proto integration** — run both example protocols over a
   real ``quam.net.build_networked_microgrid(...)`` topology. Regression-guards
   the reactive-discovery ``net`` threading (a reactive GOOSE trip in
   peer-discovery mode reaches the IED's peer IEDs — not zero) and that GOOSE
   discovery targets **only** IED peers, plus the no-cascade-by-default trip
   semantics. Skips gracefully (exit 0) if ``quam.net`` is unavailable.

Checks 1-4 use an inline stub graph with **no** dependency on ``quam.net`` (a
couple of nodes + adjacency + a shortest-path method — exactly the duck-typed
surface the protocols use), so they stand alone; check 5 exercises the real
``quam.net`` package now that it is approved.
"""
from __future__ import annotations

from collections import deque
from typing import Dict, List, Optional, Tuple

from quam.comms.messages import Message
from quam.proto import (
    MESSAGE_CLASSES,
    MessageClassId,
    MessageTier,
    all_message_classes,
    available_protocols,
    get_message_class,
    get_protocol,
    message_class_of,
    C37118TelemetryProtocol,
    GooseTripProtocol,
)


# ---------------------------------------------------------------------------
# Minimal inline stub graph (stands in for a quam.net topology)
# ---------------------------------------------------------------------------

class StubGraph:
    """Tiny undirected graph exposing the duck-typed topology surface.

    Provides ``neighbors(node)`` and ``shortest_path(a, b)`` (BFS) plus a
    ``hop_count`` — the minimum a protocol touches. Not a ``quam.net`` import.
    """

    def __init__(self, nodes: List[str], edges: List[Tuple[str, str]]) -> None:
        self.nodes = list(nodes)
        self.edges = list(edges)
        self._adj: Dict[str, List[str]] = {n: [] for n in nodes}
        for u, v in edges:
            self._adj.setdefault(u, []).append(v)
            self._adj.setdefault(v, []).append(u)

    def neighbors(self, node: str) -> List[str]:
        return list(self._adj.get(node, []))

    def shortest_path(self, src: str, dst: str) -> List[str]:
        if src == dst:
            return [src]
        prev: Dict[str, Optional[str]] = {src: None}
        q = deque([src])
        while q:
            cur = q.popleft()
            for nb in self._adj.get(cur, []):
                if nb not in prev:
                    prev[nb] = cur
                    if nb == dst:
                        path = [dst]
                        p: Optional[str] = dst
                        while prev[p] is not None:
                            p = prev[p]
                            path.append(p)
                        return list(reversed(path))
                    q.append(nb)
        return []

    def hop_count(self, src: str, dst: str) -> int:
        path = self.shortest_path(src, dst)
        return len(path) - 1 if path else -1


def _build_stub() -> StubGraph:
    """A 4-node field graph: two PMUs -> a PDC -> an MGCC, PMUs are IED peers.

        pmu0 --- pdc0 --- mgcc0
                  |
        pmu1 -----+

    pmu0 and pmu1 are also directly linked (IED peer bus) so GOOSE multicast has
    a 1-hop peer path.
    """
    nodes = ["pmu0", "pmu1", "pdc0", "mgcc0"]
    edges = [
        ("pmu0", "pdc0"),
        ("pmu1", "pdc0"),
        ("pdc0", "mgcc0"),
        ("pmu0", "pmu1"),
    ]
    return StubGraph(nodes, edges)


def _simulate_delivery(
    msg: Message, net: StubGraph, per_hop_ms: float
) -> Message:
    """Deliver ``msg`` over the stub shortest path at ``per_hop_ms`` per hop.

    Mutates and returns the message via :meth:`Message.mark_delivered`, so its
    ``status`` reflects on-time vs late against the class deadline it was stamped
    with. Falls back to a single hop if src/dst are not connected in the stub.
    """
    hops = net.hop_count(msg.src, msg.dst)
    if hops < 1:
        hops = 1
    latency_ms = int(round(per_hop_ms * hops))
    msg.mark_delivered(msg.created_ms + latency_ms)
    return msg


# ---------------------------------------------------------------------------
# 1. Latency-budget assertions (source of truth: NETWORK_ARCHITECTURE §2)
# ---------------------------------------------------------------------------

# (max_latency_ms, tier, multicast, requires_auth) exactly as documented in §2.
EXPECTED = {
    MessageClassId.GOOSE:          (3,     MessageTier.PRIMARY,   True,  True),
    MessageClassId.SAMPLED_VALUES: (1,     MessageTier.PRIMARY,   True,  False),
    MessageClassId.C37_118:        (100,   MessageTier.SECONDARY, False, False),
    MessageClassId.MMS:            (1000,  MessageTier.SECONDARY, False, True),
    MessageClassId.DNP3:           (60000, MessageTier.TERTIARY,  False, True),
    MessageClassId.IEEE_2030_5:    (60000, MessageTier.TERTIARY,  True,  True),
}


def check_message_classes() -> None:
    # Exactly the six required classes are registered.
    assert set(MESSAGE_CLASSES.keys()) == set(EXPECTED.keys()), sorted(
        c.value for c in MESSAGE_CLASSES
    )

    for cid, (lat, tier, multicast, auth) in EXPECTED.items():
        mc = get_message_class(cid)
        assert mc.max_latency_ms == lat, (cid, mc.max_latency_ms, lat)
        assert mc.tier == tier, (cid, mc.tier, tier)
        assert mc.multicast == multicast, (cid, mc.multicast, multicast)
        assert mc.requires_auth == auth, (cid, mc.requires_auth, auth)
        # Every class must carry a positive size and a valid MsgType mapping.
        assert mc.typical_bytes > 0, (cid, mc.typical_bytes)
        # Round-trip: stamping then recovering the class must be identity.
        stamped = mc.stamp(0, 0, "a", "b")
        assert stamped.deadline_ms == lat, (cid, stamped.deadline_ms)
        assert stamped.priority == mc.priority, (cid, stamped.priority)
        assert stamped.requires_auth == auth, (cid, stamped.requires_auth)
        assert message_class_of(stamped) is mc, cid

    # Tier ordering: primary budget < secondary budget < tertiary budget.
    prim = get_message_class(MessageClassId.GOOSE).max_latency_ms
    sec = get_message_class(MessageClassId.C37_118).max_latency_ms
    tert = get_message_class(MessageClassId.DNP3).max_latency_ms
    assert prim < sec < tert, (prim, sec, tert)

    # Priority ordering: protection outranks streaming outranks WAMS outranks SCADA.
    p = {cid: get_message_class(cid).priority for cid in EXPECTED}
    assert (
        p[MessageClassId.GOOSE]
        > p[MessageClassId.SAMPLED_VALUES]
        > p[MessageClassId.C37_118]
        > p[MessageClassId.MMS]
        >= p[MessageClassId.DNP3]
    ), p

    print(
        "[classes] "
        + ", ".join(
            f"{mc.class_id.value}={mc.max_latency_ms}ms/{mc.tier.value}"
            for mc in all_message_classes()
        )
    )


# ---------------------------------------------------------------------------
# 2. Registry discoverability
# ---------------------------------------------------------------------------

def check_registry() -> None:
    names = available_protocols()
    assert "c37118_telemetry" in names, names
    assert "goose_trip" in names, names
    assert get_protocol("c37118_telemetry") is C37118TelemetryProtocol
    assert get_protocol("goose_trip") is GooseTripProtocol
    print(f"[registry] protocols={names}")


# ---------------------------------------------------------------------------
# 3. Periodic protocol: C37.118 telemetry over the stub
# ---------------------------------------------------------------------------

def check_c37118(net: StubGraph) -> None:
    proto = C37118TelemetryProtocol(
        pmus=["pmu0", "pmu1"], pdc="pdc0", mgcc="mgcc0", report_period_s=0.1
    )
    c37 = get_message_class(MessageClassId.C37_118)

    # One reporting tick: 2 PMU->PDC frames + 1 PDC->MGCC aggregate = 3 messages.
    msgs = proto.on_tick(t_s=0.0, net=net, world=None)
    assert len(msgs) == 3, [(m.src, m.dst) for m in msgs]

    srcs_dsts = {(m.src, m.dst) for m in msgs}
    assert ("pmu0", "pdc0") in srcs_dsts, srcs_dsts
    assert ("pmu1", "pdc0") in srcs_dsts, srcs_dsts
    assert ("pdc0", "mgcc0") in srcs_dsts, srcs_dsts

    for m in msgs:
        # Every message carries the right class + latency budget.
        assert message_class_of(m) is c37, (m.src, m.dst, m.payload)
        assert m.deadline_ms == 100, (m.src, m.dst, m.deadline_ms)
        assert m.priority == c37.priority, m.priority
        assert m.requires_auth is False, m.requires_auth
        # Delivered over the stub path at 10 ms/hop -> within the 100 ms budget.
        _simulate_delivery(m, net, per_hop_ms=10.0)
        assert m.total_latency_ms is not None and m.total_latency_ms <= m.deadline_ms, (
            m.src, m.dst, m.total_latency_ms, m.deadline_ms,
        )
        assert m.status.value == "delivered_on_time", (m.src, m.dst, m.status)

    # Same tick again -> not yet due (period not elapsed) -> emits nothing.
    assert proto.on_tick(t_s=0.0, net=net, world=None) == []
    # After the period elapses -> due again.
    later = proto.on_tick(t_s=0.1, net=net, world=None)
    assert len(later) == 3, len(later)

    print(
        f"[c37118 ] emitted={len(proto.emitted)} "
        f"deadline_ms={msgs[0].deadline_ms} "
        f"delivered_latency_ms={msgs[0].total_latency_ms}"
    )


# ---------------------------------------------------------------------------
# 4. Event-driven protocol: GOOSE trip over the stub
# ---------------------------------------------------------------------------

def check_goose(net: StubGraph) -> None:
    goose = get_message_class(MessageClassId.GOOSE)

    # --- scheduled self-trip: pmu0 (as an IED) trips its explicit peer pmu1 ---
    proto = GooseTripProtocol(ied="pmu0", peers=["pmu1"], trip_at_s=0.5)
    # Before the scheduled time -> nothing.
    assert proto.on_tick(t_s=0.0, net=net, world=None) == []
    trips = proto.on_tick(t_s=0.5, net=net, world=None)
    assert len(trips) == 1, len(trips)
    trip = trips[0]
    assert (trip.src, trip.dst) == ("pmu0", "pmu1"), (trip.src, trip.dst)
    assert message_class_of(trip) is goose, trip.payload
    assert trip.deadline_ms == 3, trip.deadline_ms
    assert trip.priority == goose.priority, trip.priority
    assert trip.requires_auth is True, trip.requires_auth
    # 1-hop delivery at 1 ms is on time (<= 3 ms); a 5 ms hop misses the budget.
    _simulate_delivery(trip, net, per_hop_ms=1.0)
    assert trip.status.value == "delivered_on_time", trip.status
    late = goose.stamp(99, 0, "pmu0", "pmu1")
    _simulate_delivery(late, net, per_hop_ms=5.0)
    assert late.status.value == "delivered_late", (late.status, late.total_latency_ms)
    # Protection latches: a second scheduled tick does not re-trip.
    assert proto.on_tick(t_s=0.6, net=net, world=None) == []

    # --- discovered peers via the topology (peers=None -> neighbors) ---------
    proto2 = GooseTripProtocol(ied="pmu0", peers=None, trip_at_s=0.0)
    trips2 = proto2.on_tick(t_s=0.0, net=net, world=None)
    # pmu0's neighbours in the stub are pdc0 and pmu1 -> multicast to both.
    dsts = {m.dst for m in trips2}
    assert dsts == {"pdc0", "pmu1"}, dsts
    for m in trips2:
        assert message_class_of(m) is goose and m.deadline_ms == 3, (m.dst, m.deadline_ms)

    # --- reactive trip via on_message (event-driven) -------------------------
    reactor = GooseTripProtocol(ied="pmu1", peers=["pmu0"])
    fault_in = Message(
        msg_id=0, created_ms=1000, src="sensor", dst="pmu1",
        msg_type=goose.map_msg_type, priority=goose.priority,
        deadline_ms=goose.max_latency_ms, size_bytes=goose.typical_bytes,
        payload={"fault": True},
    )
    reacted = reactor.on_message(fault_in)
    assert len(reacted) == 1, len(reacted)
    r = reacted[0]
    assert (r.src, r.dst) == ("pmu1", "pmu0"), (r.src, r.dst)
    assert message_class_of(r) is goose and r.deadline_ms == 3, (r.dst, r.deadline_ms)
    # Latches after reacting.
    assert reactor.on_message(fault_in) == []

    print(
        f"[goose  ] scheduled_trips={len(trips)} discovered_peers={sorted(dsts)} "
        f"reactive_trips=1 deadline_ms={trip.deadline_ms} "
        f"on_time@1ms/hop late@5ms/hop OK"
    )


# ---------------------------------------------------------------------------
# 5. Cross-package integration: run the example protocols over a real quam.net
#    topology. Also the B1 regression: a reactive trip in
#    peer-discovery mode must reach the IED's peer IEDs (not zero), and B3: it
#    must reach *only* IED peers.
# ---------------------------------------------------------------------------

def check_net_proto_integration() -> None:
    try:
        from quam.net import build_networked_microgrid, NodeType
    except Exception as exc:  # pragma: no cover - quam.net is expected present
        print(f"[net x proto] SKIP - quam.net unavailable ({exc!r})")
        return

    net = build_networked_microgrid(3, "ieee13", "consensus")
    c37 = get_message_class(MessageClassId.C37_118)
    goose = get_message_class(MessageClassId.GOOSE)

    # Pick real device ids for microgrid 0 from the actual topology.
    ieds = sorted(n.id for n in net.nodes_of_type(NodeType.IED) if n.microgrid_id == "mg0")
    pmus = sorted(n.id for n in net.nodes_of_type(NodeType.PMU) if n.microgrid_id == "mg0")
    pdc = next(n.id for n in net.nodes_of_type(NodeType.PDC) if n.microgrid_id == "mg0")
    mgcc = next(n.id for n in net.nodes_of_type(NodeType.MGCC) if n.microgrid_id == "mg0")
    assert len(ieds) >= 2 and len(pmus) >= 1, (ieds, pmus)
    ied0 = ieds[0]

    # --- C37.118 telemetry over the real topology -------------------------
    tele = C37118TelemetryProtocol(pmus=pmus, pdc=pdc, mgcc=mgcc, report_period_s=0.1)
    tmsgs = tele.on_tick(t_s=0.0, net=net, world=None)
    assert len(tmsgs) == len(pmus) + 1, (len(tmsgs), len(pmus))
    for m in tmsgs:
        # On-topology and routable over the real graph.
        assert net.has_node(m.src) and net.has_node(m.dst), (m.src, m.dst)
        path = net.shortest_path(m.src, m.dst)
        assert path and len(path) >= 2, (m.src, m.dst, path)
        # Right class + latency budget; real path latency within the budget.
        assert message_class_of(m) is c37 and m.deadline_ms == 100, (m.dst, m.deadline_ms)
        lat = net.path_latency_ms(path)
        assert lat <= m.deadline_ms, (m.src, m.dst, lat, m.deadline_ms)

    # --- B1: reactive discovery-mode GOOSE trip must reach IED peers ------
    # Reference: the IED's IED-typed neighbours (what a GOOSE interlock targets).
    ied_neighbors = sorted(
        nb for nb in net.neighbors(ied0)
        if net.node(nb).node_type == NodeType.IED
    )
    assert ied_neighbors, (ied0, net.neighbors(ied0))  # builder wires an IED ring

    # (a) net threaded directly into on_message (extended signature).
    react_direct = GooseTripProtocol(ied=ied0, peers=None)
    fault = Message(
        msg_id=0, created_ms=1000, src="fault_src", dst=ied0,
        msg_type=goose.map_msg_type, priority=goose.priority,
        deadline_ms=goose.max_latency_ms, size_bytes=goose.typical_bytes,
        payload={"fault": True},
    )
    trips_a = react_direct.on_message(fault, net=net)
    dsts_a = sorted(m.dst for m in trips_a)
    assert len(trips_a) >= 1, "reactive discovery-mode trip must not emit zero"  # B1
    assert dsts_a == ied_neighbors, ("direct", dsts_a, ied_neighbors)  # B1 + B3

    # (b) net cached from a prior on_tick, then base 1-arg on_message(msg).
    react_cached = GooseTripProtocol(ied=ied0, peers=None)
    react_cached.on_tick(t_s=0.0, net=net, world=None)  # caches topology, no trip
    trips_b = react_cached.on_message(fault)  # base signature; uses cached net
    dsts_b = sorted(m.dst for m in trips_b)
    assert dsts_b == ied_neighbors, ("cached", dsts_b, ied_neighbors)  # B1 + B3

    for m in trips_a + trips_b:
        assert message_class_of(m) is goose and m.deadline_ms == 3, (m.dst, m.deadline_ms)
        assert m.src == ied0, m.src

    # --- B3: scheduled discovery-mode trip also targets only IED peers ----
    sched = GooseTripProtocol(ied=ied0, peers=None, trip_at_s=1.0)
    strips = sched.on_tick(t_s=1.0, net=net, world=None)
    assert sorted(m.dst for m in strips) == ied_neighbors, (
        "scheduled", sorted(m.dst for m in strips), ied_neighbors,
    )
    # Non-IED neighbours (der_ctrl/pmu/mgcc) are excluded.
    non_ied = [nb for nb in net.neighbors(ied0) if net.node(nb).node_type != NodeType.IED]
    assert not (set(m.dst for m in strips) & set(non_ied)), (non_ied, [m.dst for m in strips])

    # --- B2: an ordinary delivered peer trip does NOT cascade by default --
    peer_trip = goose.stamp(0, 1000, ied_neighbors[0], ied0, payload={"kind": "trip"})
    quiet = GooseTripProtocol(ied=ied0, peers=None)
    quiet.on_tick(t_s=0.0, net=net, world=None)
    assert quiet.on_message(peer_trip, net=net) == [], "received trip must not cascade by default"
    # ...but opt-in interlock forwarding still works when explicitly enabled.
    forwarder = GooseTripProtocol(ied=ied0, peers=None, react_to_received_trips=True)
    forwarder.on_tick(t_s=0.0, net=net, world=None)
    fwd = forwarder.on_message(peer_trip, net=net)
    assert sorted(m.dst for m in fwd) == ied_neighbors, (sorted(m.dst for m in fwd), ied_neighbors)

    print(
        f"[net x proto] nodes={len(net.nodes)} ied={ied0} ied_peers={ied_neighbors} "
        f"c37118_msgs={len(tmsgs)} reactive_discovery_trips={len(trips_a)} "
        f"(direct & cached) cascade_default=off forwarding_optin=on OK"
    )


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> None:
    net = _build_stub()
    check_message_classes()
    check_registry()
    check_c37118(net)
    check_goose(net)
    check_net_proto_integration()
    print("PROTO SELFTEST OK")


if __name__ == "__main__":
    main()
