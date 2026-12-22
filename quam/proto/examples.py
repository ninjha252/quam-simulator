"""Example protocols built on the QuAM v2 protocol SDK.

Reference protocols demonstrating the :class:`~quam.proto.protocol.Protocol`
seam and the message-class registry:

* :class:`C37118TelemetryProtocol` — **periodic** WAMS telemetry: each PMU streams
  an IEEE C37.118 frame to its PDC every reporting period; the PDC aggregates and
  forwards one frame up to the MGCC. Exercises the ``on_tick`` hook and the
  ``C37_118`` (secondary, 100 ms budget) message class.
* :class:`GooseTripProtocol` — **event-driven** protection: on a fault flag the
  owning IED multicasts an IEC 61850 GOOSE trip to its peer IEDs. Exercises the
  ``on_message`` hook (reactive) plus an optional scheduled self-trigger on
  ``on_tick``, and the ``GOOSE`` (primary, 3 ms budget) message class.
* :class:`CongestionProtocol` — **scenario-driven bulk load** for inducing
  congestion: a low-priority (DNP3) flood that saturates a link so the
  priority-weighted queuing model degrades bulk control while protection stays
  crisp.
* :class:`SecondarySetpointProtocol` — **periodic secondary control**:
  once per ~1 s the MGCC ships a coordinated V/f-restoration + shed
  setpoint **down** to each DER over the ``MMS`` (secondary, 1 s budget) class.
  This is the ``Control setpoint  MGCC → DER  MMS`` flow — the *down*-link
  comms layer alone never instantiated. Because MMS (priority 60) sits **below** C37.118
  telemetry (70) but **above** a DNP3 flood (40), these setpoints are the
  priority-correct congestion victim: under a DNP3 flood they queue/tail-drop past
  their 1 s deadline (falling back to primary droop) while C37.118 telemetry stays
  protected — the honest emergent EENS coupling.

All are registered in ``PROTOCOL_REGISTRY`` so a scenario can instantiate them by
name. None import ``quam.net``: they use only a duck-typed ``net`` (optional
``neighbors`` / ``shortest_path`` / ``node`` / ``nodes_in_microgrid``), so they run
against the self-test's inline stub graph or a real ``quam.net`` topology
interchangeably.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence

from ..comms.messages import Message
from .message_classes import MessageClassId
from .protocol import Protocol, register_protocol


def _ms(t_s: float) -> int:
    """Simulation seconds -> integer milliseconds (Message timestamp units)."""
    return int(round(float(t_s) * 1000.0))


def _neighbors(net: Any, node: str) -> List[str]:
    """Best-effort neighbour lookup on a duck-typed topology (empty if absent)."""
    fn = getattr(net, "neighbors", None)
    if fn is None:
        return []
    try:
        return list(fn(node))
    except Exception:
        return []


def _node_type_name(net: Any, node_id: str) -> Optional[str]:
    """Return the upper-cased NodeType name of ``node_id`` if the topology exposes it.

    Duck-typed: uses ``net.node(id).node_type`` when present (as ``quam.net``
    provides). Returns ``None`` if the topology carries no node-type information
    (e.g. a bare stub graph), so callers can degrade gracefully.
    """
    getter = getattr(net, "node", None)
    if getter is None:
        return None
    try:
        nt = getattr(getter(node_id), "node_type", None)
    except Exception:
        return None
    if nt is None:
        return None
    # NodeType is a (str) Enum; prefer its member name, else its string value.
    return str(getattr(nt, "name", nt)).upper()


def _ied_peers(net: Any, ied: str) -> List[str]:
    """Neighbours of ``ied`` filtered to peer **IEDs** for GOOSE interlock multicast.

    The networked-microgrid builder wires an explicit GOOSE interlock ring among
    IEDs, so a GOOSE trip should reach peer IEDs — not the ``der_ctrl`` / ``pmu`` /
    ``mgcc`` nodes that also happen to be adjacent. When the topology exposes node
    types we keep only ``IED`` neighbours; when it does not (a type-less stub), we
    fall back to all neighbours so the duck-typed contract still holds.
    """
    neigh = _neighbors(net, ied)
    typed = [(n, _node_type_name(net, n)) for n in neigh]
    if any(t is not None for _, t in typed):
        return [n for n, t in typed if t == "IED"]
    return neigh  # no type info available -> preserve prior (all-neighbour) behaviour


# ---------------------------------------------------------------------------
# Periodic telemetry: PMU -> PDC -> MGCC over IEEE C37.118
# ---------------------------------------------------------------------------

@register_protocol("c37118_telemetry")
class C37118TelemetryProtocol(Protocol):
    """Periodic PMU -> PDC -> MGCC synchrophasor telemetry (IEEE C37.118).

    Every ``report_period_s`` the protocol emits, per PMU, a C37.118 telemetry
    message ``pmu -> pdc``; it then emits one aggregated ``pdc -> mgcc`` frame
    carrying the collected PMU ids. All messages are stamped with the ``C37_118``
    message class (secondary tier, 100 ms budget).

    Parameters
    ----------
    pmus:
        PMU node ids that stream phasors.
    pdc:
        The phasor data concentrator node id.
    mgcc:
        The microgrid central controller node id the PDC reports to.
    report_period_s:
        Reporting interval in seconds (default 0.1 s ~ 10 frames/s, well within
        the 10-100 ms WAMS envelope).
    """

    name = "c37118_telemetry"

    def __init__(
        self,
        pmus: Sequence[str],
        pdc: str,
        mgcc: str,
        report_period_s: float = 0.1,
        name: Optional[str] = None,
    ) -> None:
        super().__init__(name=name)
        self.pmus: List[str] = list(pmus)
        self.pdc = pdc
        self.mgcc = mgcc
        self.report_period_s = float(report_period_s)
        self._last_report_s: Optional[float] = None

    def _due(self, t_s: float) -> bool:
        """True when a reporting period boundary has been reached at ``t_s``."""
        if self.report_period_s <= 0.0:
            return True
        if self._last_report_s is None:
            return True
        return (t_s - self._last_report_s) >= (self.report_period_s - 1e-9)

    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        if not self._due(t_s):
            return []
        self._last_report_s = t_s
        created = _ms(t_s)
        out: List[Message] = []

        # 1) Each PMU -> PDC (raw phasor frame).
        for pmu in self.pmus:
            out.append(
                self.emit(
                    MessageClassId.C37_118,
                    created,
                    src=pmu,
                    dst=self.pdc,
                    payload={
                        "kind": "synchrophasor",
                        "pmu": pmu,
                        "t_s": float(t_s),
                    },
                )
            )

        # 2) PDC -> MGCC (one aggregated frame for all PMUs it concentrates).
        out.append(
            self.emit(
                MessageClassId.C37_118,
                created,
                src=self.pdc,
                dst=self.mgcc,
                payload={
                    "kind": "pdc_aggregate",
                    "pmus": list(self.pmus),
                    "t_s": float(t_s),
                },
            )
        )
        return out


# ---------------------------------------------------------------------------
# Event-driven protection: GOOSE trip on a fault flag
# ---------------------------------------------------------------------------

@register_protocol("goose_trip")
class GooseTripProtocol(Protocol):
    """Event-driven IEC 61850 GOOSE trip protocol.

    The owning IED multicasts a GOOSE trip to its peer IEDs when it observes a
    fault. Two triggers:

    * **reactive** (:meth:`on_message`): a delivered message whose payload has a
      truthy ``fault`` triggers a trip to peers. A delivered peer *trip* only
      re-triggers when ``react_to_received_trips=True`` (opt-in interlock
      forwarding), so ordinary trip delivery does not cascade.
    * **scheduled** (:meth:`on_tick`): if ``trip_at_s`` is set, the IED self-trips
      once at that time — makes the self-test self-contained without needing an
      external fault source.

    Trip messages are stamped with the ``GOOSE`` class (primary tier, 3 ms budget)
    and, because GOOSE is multicast, one message is emitted per peer IED.

    Parameters
    ----------
    ied:
        This protocol's owning IED node id (the trip source).
    peers:
        Explicit peer IED ids to trip. If ``None``, peers are discovered from the
        topology's IED neighbours (``neighbors(ied)`` filtered to ``NodeType.IED``
        when the topology exposes node types) at trip time.
    trip_at_s:
        Optional simulation time (s) at which to self-trip once. ``None`` disables
        the scheduled trigger (protocol is then purely reactive).
    react_to_received_trips:
        If ``True``, a *delivered* GOOSE trip (``payload["kind"]=="trip"``) also
        triggers this IED — an explicit interlock-forwarding / cascade mode.
        Default ``False`` so a received trip is **not** conflated with a locally
        detected fault (avoids unintended trip cascades); the ``_tripped`` latch
        bounds forwarding to one hop per instance even when enabled.
    """

    name = "goose_trip"

    def __init__(
        self,
        ied: str,
        peers: Optional[Sequence[str]] = None,
        trip_at_s: Optional[float] = None,
        name: Optional[str] = None,
        react_to_received_trips: bool = False,
    ) -> None:
        super().__init__(name=name)
        self.ied = ied
        self.peers: Optional[List[str]] = list(peers) if peers is not None else None
        self.trip_at_s: Optional[float] = trip_at_s
        self.react_to_received_trips = bool(react_to_received_trips)
        self._tripped = False
        # Last topology seen (via on_tick); lets a reactive on_message(msg) that
        # is called with the base 1-arg signature still discover peers. See B1.
        self._last_net: Any = None

    # -- trip emission -------------------------------------------------
    def trip(
        self,
        t_s: float,
        net: Any = None,
        reason: str = "fault",
        *,
        is_attack: bool = False,
        attack_label: str = "",
    ) -> List[Message]:
        """Multicast a GOOSE trip to every peer IED; return the messages.

        Idempotent per instance: after the first trip, further calls are no-ops
        (protection latches) until :meth:`reset`. Peers are the explicit ``peers``
        list if given, else the IED neighbours discovered from ``net`` (falling
        back to the cached topology from the last ``on_tick`` if ``net`` is None).
        """
        if self._tripped:
            return []
        if net is not None:
            self._last_net = net
        topo = net if net is not None else self._last_net
        peers = self.peers if self.peers is not None else _ied_peers(topo, self.ied)
        created = _ms(t_s)
        out: List[Message] = []
        for peer in peers:
            out.append(
                self.emit(
                    MessageClassId.GOOSE,
                    created,
                    src=self.ied,
                    dst=peer,
                    payload={
                        "kind": "trip",
                        "reason": reason,
                        "t_s": float(t_s),
                    },
                    is_attack=is_attack,
                    attack_label=attack_label,
                )
            )
        self._tripped = bool(out) or self._tripped
        return out

    # -- hooks ---------------------------------------------------------
    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        # Cache the topology so a subsequent reactive on_message() can discover
        # peers even when the caller uses the base 1-arg on_message signature.
        if net is not None:
            self._last_net = net
        if (
            self.trip_at_s is not None
            and not self._tripped
            and t_s >= self.trip_at_s - 1e-9
        ):
            return self.trip(t_s, net, reason="scheduled_fault")
        return []

    def on_message(self, msg: Message, net: Any = None) -> List[Message]:
        """Reactive hook. Trips on a locally detected fault.

        A message triggers a trip when its payload has a truthy ``fault``. A
        delivered peer trip (``kind=="trip"``) triggers a trip **only** when this
        instance was constructed with ``react_to_received_trips=True`` (explicit
        interlock forwarding), so ordinary trip delivery does not cascade (B2).

        ``net`` may be passed by a caller that has the topology; otherwise the
        topology cached from the last :meth:`on_tick` is used, so peer discovery
        works reactively in either case (B1).
        """
        payload = msg.payload or {}
        is_fault = bool(payload.get("fault"))
        if not is_fault and self.react_to_received_trips:
            is_fault = payload.get("kind") == "trip"
        if is_fault and not self._tripped:
            # React at the delivery time if known, else the creation time.
            when_ms = msg.delivered_ms if msg.delivered_ms is not None else msg.created_ms
            topo = net if net is not None else self._last_net
            return self.trip(when_ms / 1000.0, topo, reason="reacted_fault")
        return []

    def reset(self) -> None:
        super().reset()
        self._tripped = False
        self._last_net = None


# ---------------------------------------------------------------------------
# Bulk background load generator — inducible congestion source
# ---------------------------------------------------------------------------

@register_protocol("congestion")
class CongestionProtocol(Protocol):
    """Scenario-driven bulk-load emitter for **inducing congestion**.

    Each tick in the active window ``[start_s, end_s]`` it emits ``msgs_per_tick``
    large low-priority messages (default the ``DNP3`` tertiary class, priority 40)
    across every configured endpoint edge. The traffic rides the *exact same*
    admit path as any other message, so its bytes land in the delivery provider's
    per-link offered-load account naturally and drive up per-link utilization
    (``rho``) — degrading bulk control while higher-priority protection (GOOSE/SV)
    stays crisp under the priority-weighted queuing model (:mod:`quam.comms.qos`).

    **Inert by default.** With ``msgs_per_tick == 0`` (the default) it emits
    nothing, so wiring it costs nothing until a scenario dials load — preserving
    the baseline.

    Parameters
    ----------
    edges:
        Iterable of ``(src, dst)`` endpoint id pairs to flood. Each pair gets
        ``msgs_per_tick`` messages per active tick.
    msgs_per_tick:
        Number of bulk messages emitted **per edge** each active tick (0 = inert).
    size_bytes:
        Size of each bulk message (bytes). Large values saturate a link faster.
    message_class:
        The :class:`MessageClassId` (or its string) to stamp bulk traffic with;
        defaults to ``DNP3`` (tertiary, low priority) so it queues behind control.
    start_s, end_s:
        Active window in simulation seconds. ``end_s=None`` means "no end". The
        emitter is silent outside ``[start_s, end_s]``.
    """

    name = "congestion"

    def __init__(
        self,
        edges: Sequence[Sequence[str]],
        msgs_per_tick: int = 0,
        size_bytes: int = 20_000,
        message_class: Any = MessageClassId.DNP3,
        start_s: float = 0.0,
        end_s: Optional[float] = None,
        name: Optional[str] = None,
    ) -> None:
        super().__init__(name=name)
        self.edges: List[tuple] = [tuple(e) for e in edges]
        self.msgs_per_tick = int(msgs_per_tick)
        self.size_bytes = int(size_bytes)
        self.message_class = message_class
        self.start_s = float(start_s)
        self.end_s = end_s if end_s is None else float(end_s)

    def _active(self, t_s: float) -> bool:
        if self.msgs_per_tick <= 0 or not self.edges:
            return False
        if t_s < self.start_s - 1e-9:
            return False
        if self.end_s is not None and t_s > self.end_s + 1e-9:
            return False
        return True

    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        if not self._active(t_s):
            return []
        created = _ms(t_s)
        out: List[Message] = []
        for src, dst in self.edges:
            for _ in range(self.msgs_per_tick):
                out.append(
                    self.emit(
                        self.message_class,
                        created,
                        src=str(src),
                        dst=str(dst),
                        payload={"kind": "bulk_load", "t_s": float(t_s)},
                        size_bytes=self.size_bytes,
                    )
                )
        return out


# ---------------------------------------------------------------------------
# Periodic secondary control: MGCC -> each DER over IEC 61850 MMS
# ---------------------------------------------------------------------------

# Secondary-control defaults — CITED constants, never fit to an EENS number
# (constants-honesty rule). Restoration targets are the
# nominal set-points secondary control drives toward (removing droop's steady-state
# offset); they are pinned by the payload schema, not tuned here.
_F_RESTORE_HZ = 60.0    # nominal system frequency (secondary V/f restoration target)
_V_RESTORE_PU = 1.00    # nominal voltage (Guerrero 2011; V0=1.00 pu)
# Control period: IEC 61850 MMS "100 ms - 1 s" -> the 1 s cadence the
# MMS class's 1000 ms deadline budgets one cycle for (message_classes.py MMS).
_CONTROL_PERIOD_S = 1.0


def _der_ctrls_in_mg(net: Any, mg: str) -> List[str]:
    """DER_CTRL node ids owned by microgrid ``mg`` on a duck-typed topology.

    Prefers ``net.nodes_in_microgrid(mg)`` filtered to ``DER_CTRL`` (what
    ``quam.net.Network`` exposes); falls back to node-type inspection over
    ``net.nodes`` when only the barer surface is present. Returns ``[]`` when the
    topology carries no node-type information (a type-less stub), so a scenario that
    passes explicit ``ders`` never depends on discovery. Deterministically sorted.
    """
    getter = getattr(net, "nodes_in_microgrid", None)
    nodes: List[Any] = []
    if callable(getter):
        try:
            nodes = list(getter(mg))
        except Exception:
            nodes = []
    if not nodes:
        allnodes = getattr(net, "nodes", None)
        if allnodes is not None:
            try:
                nodes = [n for n in allnodes if getattr(n, "microgrid_id", None) == mg]
            except Exception:
                nodes = []
    out: List[str] = []
    for n in nodes:
        nt = getattr(n, "node_type", None)
        name = str(getattr(nt, "name", nt)).upper() if nt is not None else ""
        if name == "DER_CTRL":
            nid = getattr(n, "id", None)
            if isinstance(nid, str):
                out.append(nid)
    return sorted(out)


@register_protocol("secondary_setpoint")
class SecondarySetpointProtocol(Protocol):
    """Periodic MGCC -> DER secondary-control setpoints over IEC 61850 MMS.

    Once per ``control_period_s`` (default 1 s) the MGCC of a microgrid emits one
    ``MMS`` :class:`Message` **per DER**, carrying the coordinated setpoint the
    secondary controller decided (proportional power share, V/f restoration to
    nominal, and a critical-load-first shed slice). This instantiates the
    ``Control setpoint  MGCC → DER  MMS  ~1 s`` *down*-link.

    The protocol is a **serializer**: the coordinated setpoint math lives in the
    power layer (``SecondaryController``); this class only wires, stamps and
    deadline-budgets the frames. Three ways to supply the per-DER setpoint fields,
    tried in order, so the protocol runs standalone yet defers to real control math
    when present:

    1. ``setpoint_source`` — a callable ``(mg, der, t_s, world) -> dict`` or a
       plain ``{der_id: dict}`` map passed at construction.
    2. ``world.extra[world_setpoint_key]`` — a ready ``{der_id: dict}`` map the
       power/secondary layer published this tick (the recommended production path:
       control math in ``power/``, wire in ``proto/``).
    3. a deterministic, RNG-free **self-computed** fallback (equal capacity share,
       nominal V/f restoration, zero baseline shed) — keeps the self-test and any
       proto-only run self-contained without pulling in ``quam.power``.

    Every emitted frame carries the **existing** ``MMS`` class (priority 60,
    ``max_latency_ms`` 1000). No new message class is introduced. Because MMS sits
    below C37.118 (70) and above DNP3 (40) in the priority-weighted queuing model, a
    DNP3 flood degrades these setpoints while C37.118 telemetry stays crisp — the
    honest-victim property.

    Parameters
    ----------
    mgcc:
        This microgrid's central-controller node id (the setpoint **source**).
    ders:
        The target DER_CTRL node ids. If ``None`` they are discovered from the
        topology (``nodes_in_microgrid(mg)`` filtered to ``DER_CTRL``) at emit time,
        so the protocol tracks whatever ``build_networked_microgrid`` produced.
    mg:
        The owning microgrid id (e.g. ``"mg0"``) stamped into every payload for the
        power reducer. If ``None`` it is inferred from ``mgcc`` (``mgcc.mg0`` ->
        ``mg0``).
    control_period_s:
        Setpoint cadence in seconds (default 1.0 s; cite IEC 61850
        MMS 100 ms-1 s — the class's 1000 ms deadline budgets exactly one cycle).
    setpoint_source:
        Optional callable or ``{der_id: dict}`` map supplying setpoint fields
        (mode 1 above). ``None`` -> fall through to modes 2/3.
    world_setpoint_key:
        ``world.extra`` key to read a ready per-DER setpoint map from (mode 2).
        Default ``"secondary_setpoints"``.
    """

    name = "secondary_setpoint"

    def __init__(
        self,
        mgcc: str,
        ders: Optional[Sequence[str]] = None,
        mg: Optional[str] = None,
        control_period_s: float = _CONTROL_PERIOD_S,
        setpoint_source: Any = None,
        world_setpoint_key: str = "secondary_setpoints",
        name: Optional[str] = None,
    ) -> None:
        super().__init__(name=name)
        self.mgcc = mgcc
        self.ders: Optional[List[str]] = list(ders) if ders is not None else None
        self.mg: Optional[str] = mg if mg is not None else _infer_mg(mgcc)
        self.control_period_s = float(control_period_s)
        self.setpoint_source = setpoint_source
        self.world_setpoint_key = str(world_setpoint_key)
        # Monotonically increasing setpoint epoch (ZOH/freshness at the consumer).
        self._epoch: int = 0
        self._last_emit_s: Optional[float] = None
        # Last topology seen (so a mid-run discovery uses the live graph).
        self._last_net: Any = None

    # -- routing contract ----------------------------------------------
    def owned_nodes(self) -> List[str]:
        """DER ids that receive these setpoints (dst routing for the runner).

        Honoured by ``ProtocolRunner`` (`_protocol_owned_nodes`) so a delivered
        setpoint is dispatched to this protocol's ``on_message`` if a reactive hook
        is ever added; today it is emit-only, but declaring the DER dst space keeps
        the delivered-setpoint routing correct and explicit.
        """
        if self.ders is not None:
            return list(self.ders)
        if self._last_net is not None and self.mg is not None:
            return _der_ctrls_in_mg(self._last_net, self.mg)
        return []

    # -- due gate ------------------------------------------------------
    def _due(self, t_s: float) -> bool:
        if self.control_period_s <= 0.0:
            return True
        if self._last_emit_s is None:
            return True
        return (t_s - self._last_emit_s) >= (self.control_period_s - 1e-9)

    # -- setpoint resolution (serializer, control math is external) ----
    def _resolve_ders(self, net: Any) -> List[str]:
        if self.ders is not None:
            return list(self.ders)
        if net is not None and self.mg is not None:
            return _der_ctrls_in_mg(net, self.mg)
        return []

    def _setpoint_for(
        self, der: str, ders: List[str], t_s: float, world: Any
    ) -> Dict[str, Any]:
        """The coordinated setpoint fields for ``der`` (modes 1/2/3 above).

        Returns only the *control* fields (p/q/f/v/shed); the envelope fields
        (kind/mg/der/epoch/issued_ms) are added by :meth:`on_tick`.
        """
        # Mode 1: explicit source (callable or map) supplied at construction.
        src = self.setpoint_source
        if src is not None:
            got = _lookup_setpoint(src, self.mg, der, t_s, world)
            if got is not None:
                return dict(got)
        # Mode 2: a ready map the power/secondary layer published this tick.
        if world is not None:
            extra = getattr(world, "extra", None)
            if isinstance(extra, dict):
                pub = extra.get(self.world_setpoint_key)
                if isinstance(pub, dict):
                    got = pub.get(der)
                    if isinstance(got, dict):
                        return dict(got)
        # Mode 3: deterministic, RNG-free self-computed fallback. Equal-capacity
        # proportional share (the coordinated optimum in the absence of external
        # capacities), V/f restoration to nominal, zero baseline shed. Purely a
        # function of the DER set, so the same topology yields identical setpoints.
        n = max(1, len(ders))
        return {
            "p_setpoint_pu": round(1.0 / float(n), 12),
            "q_setpoint_pu": 0.0,
            "f_restore_hz": _F_RESTORE_HZ,
            "v_restore_pu": _V_RESTORE_PU,
            "shed_plan_frac": 0.0,
        }

    # -- hooks ---------------------------------------------------------
    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        if net is not None:
            self._last_net = net
        if not self._due(t_s):
            return []
        ders = self._resolve_ders(net if net is not None else self._last_net)
        if not ders:
            # Nothing to address yet (topology not seen / empty microgrid): do not
            # advance the epoch or the emit clock, so the next tick retries cleanly.
            return []
        self._last_emit_s = t_s
        self._epoch += 1
        created = _ms(t_s)
        out: List[Message] = []
        for der in ders:
            sp = self._setpoint_for(der, ders, t_s, world)
            # Payload = the pinned controller contract, field-for-field.
            payload: Dict[str, Any] = {
                # "message_class" is added by MessageClass.stamp.
                "kind": "secondary_setpoint",
                "mg": self.mg,
                "der": der,
                "epoch": self._epoch,
                "issued_ms": created,
                "p_setpoint_pu": float(sp.get("p_setpoint_pu", 0.0)),
                "q_setpoint_pu": float(sp.get("q_setpoint_pu", 0.0)),
                "f_restore_hz": float(sp.get("f_restore_hz", _F_RESTORE_HZ)),
                "v_restore_pu": float(sp.get("v_restore_pu", _V_RESTORE_PU)),
                "shed_plan_frac": float(sp.get("shed_plan_frac", 0.0)),
            }
            out.append(
                self.emit(
                    MessageClassId.MMS,
                    created,
                    src=self.mgcc,
                    dst=der,
                    payload=payload,
                )
            )
        return out

    def reset(self) -> None:
        super().reset()
        self._epoch = 0
        self._last_emit_s = None
        self._last_net = None


def _infer_mg(node_id: Optional[str]) -> Optional[str]:
    """Owning ``mg{i}`` from a dotted node id (``mgcc.mg0`` -> ``mg0``); else None.

    Kept local so ``quam.proto`` stays free of a ``quam.core`` import; matches the
    ``loop_keys.microgrid_of`` convention.
    """
    if node_id is None:
        return None
    for part in str(node_id).split("."):
        if part.startswith("mg") and part[2:].isdigit():
            return part
    return None


def _lookup_setpoint(
    src: Any, mg: Optional[str], der: str, t_s: float, world: Any
) -> Optional[Dict[str, Any]]:
    """Resolve a setpoint dict from a callable source or a ``{der: dict}`` map."""
    if callable(src):
        try:
            got = src(mg, der, t_s, world)
        except TypeError:
            # Tolerate a simpler ``src(der)`` signature.
            try:
                got = src(der)
            except Exception:
                return None
        except Exception:
            return None
        return got if isinstance(got, dict) else None
    if isinstance(src, dict):
        got = src.get(der)
        return got if isinstance(got, dict) else None
    return None


__all__ = [
    "C37118TelemetryProtocol",
    "GooseTripProtocol",
    "CongestionProtocol",
    "SecondarySetpointProtocol",
]
