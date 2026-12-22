"""Layered message-delivery model + protocol runner for QuAM v2.

``LayeredCommsProvider`` owns a real per-message delivery lifecycle over the
``quam.net`` topology, using ``quam.proto`` message classes for per-class
latency/loss. It is the successor to the ``BusResetProvider``: it
absorbs that provider's job (clearing ``world.extra[MESSAGES]`` each tick) while
adding the admit -> route -> latency/loss -> inflight -> deliver lifecycle.

Two topologies, on purpose
--------------------------
* The **delivery lifecycle** runs on a :class:`quam.net.network.Network` built by
  ``build_networked_microgrid`` (device-id space: ``derms``, ``mgcc.mg0``,
  ``pmu.mg0.0`` …). This is where routing, per-hop loss and per-class latency live.
* The **QoS / control-quality** slice (``world.comms.control_quality[mg{i}]``,
  ``link_latency_ms``, ``link_loss``) is computed by a *composed*
  :class:`~quam.comms.provider.AnalyticCommsProvider` over its **own** mgcc
  topology (mg{i} space). This keeps the QBER -> control-quality coupling that the
  regression relies on **byte-for-byte identical** — the layered provider
  *adds* delivery, it does not replace the analytic QoS model.

The two share the same key-wait curve: QBER on a delivery-path ``QUANTUM_CHANNEL``
hop inflates end-to-end latency via the reused
:meth:`AnalyticCommsProvider._key_wait_ms`, so a high-QBER scenario pushes a
message past its class deadline and it classifies **late** — the mechanism the
latency-classed regression asserts.

Determinism
-----------
Every per-message loss Bernoulli is drawn from a single stream
(``derive_rng(seed, "comms_delivery")``) in a fixed order (message admit order),
so the same seed yields identical ``world.extra[COMMS_STATS]``.
The QoS terms (jitter, congestion tail-drop) draw from **separate** named
substreams (``comms_jitter`` / ``comms_congestion``) so that enabling them does
**not** perturb the existing ``comms_delivery`` loss sequence — the single most
important back-compat detail of the QoS model. All its terms are
additive-to-latency / multiplicative-to-survival and default **off / inert**
(``QosParams`` defaults), so with QoS disabled ``e2e_ms``/``survive`` reduce to
the values byte-for-byte and ``python3 -m quam.scenarios.regression``
stays 16/16.

No SimPy / NetworkX; pure Python, no new dependencies.
"""
from __future__ import annotations

import random
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from ..core import derive_rng
from ..core.interfaces import CommsProvider, WorldState
from ..core.loop_keys import (
    COMMS_STATS,
    DELIVERED_MESSAGES,
    MESSAGES,
    mgcc_node,
    microgrid_of,
)
from .messages import DeliveryStatus, Message
from .provider import AnalyticCommsProvider
from .qos import (
    LinkLoadAccount,
    QosParams,
    congestion_drop_p,
    jitter_ms,
    queue_delay_ms,
    serialization_hop_ms,
)

# ``quam.net`` is a package that does NOT import ``quam.comms``,
# so importing it at module load creates no cycle and surfaces a broken dependency
# early. ``quam.proto`` DOES import ``quam.comms.messages`` at load, so a module in
# ``quam.comms`` that imported ``quam.proto`` eagerly would form an import cycle
# (proto-first: proto -> comms.__init__ -> delivery -> proto, still initialising).
# The ``quam.proto`` symbols are therefore imported **lazily**, inside the two
# methods that use them (:meth:`ProtocolRunner.default_wire_c37118` and
# :meth:`LayeredCommsProvider._admit`), which breaks the cycle regardless of which
# package is imported first.
from ..net import Network, build_networked_microgrid
from ..net.components import LinkType, NodeType

if TYPE_CHECKING:  # annotations only (``from __future__ import annotations`` -> strings)
    from ..proto import Protocol


# ---------------------------------------------------------------------------
# Protocol runner — instantiate + drive configured Protocols
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# G8 helpers -- segmentation arming, the operator workstation, lazy imports
# ---------------------------------------------------------------------------
#: The operator / engineering workstation id. Classifies to the Operator enclave
#: via ``quam.comms.enclaves`` (the ``hmi`` prefix).
OPERATOR_WORKSTATION_ID = "hmi.ops"


def _enclaves():
    from quam.comms import enclaves
    return enclaves


def _defense_arms_segmentation(params: Dict[str, Any]) -> bool:
    """Does the armed defense profile enable zones-and-conduits (IEC 62443 FR5)?

    Resolved through the same factory the defense gate uses, so the answer
    cannot drift from the profile. Mirrors the G5 coupling in
    ``quam.threats.industroyer``.
    """
    strategy = params.get("defense") or params.get("defense_strategy")
    if not strategy:
        return False
    try:
        from quam.defenses.config import get_defense_config
        return bool(get_defense_config(str(strategy)).enable_network_segmentation)
    except Exception:
        return False


def _wants_operator_workstation(params: Dict[str, Any]) -> bool:
    """Build the HMI node when asked, or when an attack is placed on it."""
    if params.get("operator_workstation"):
        return True
    entry = str(params.get("attack_entry_node") or "")
    return entry.startswith("hmi")


def _add_operator_workstation(net) -> None:
    """Attach an operator workstation to the DERMS (Operator <-> Server conduit).

    SAND2013-5472's Operator enclave holds the HMI client, which talks to the HMI
    server / EMS in the Server enclave -- so the workstation hangs off ``derms``.
    Link parameters are PROJECT-OWN placeholders for a plant-LAN Ethernet hop.
    """
    from quam.net.components import Link, LinkType, Node, NodeType
    if net.has_node(OPERATOR_WORKSTATION_ID):
        return
    net.add_node(Node(id=OPERATOR_WORKSTATION_ID, node_type=NodeType.HMI,
                      microgrid_id=None, params={"role": "operator_hmi"}))
    net.add_link(Link(a=OPERATOR_WORKSTATION_ID, b="derms",
                      link_type=LinkType.ETHERNET, latency_ms=5.0,
                      bandwidth_bps=100_000_000.0, loss=0.0001, distance_km=0.0,
                      protocols_supported=["DNP3", "IEC104", "MMS"],
                      params={"tier": "enterprise", "jitter_ms": 1.0}))


class ProtocolRunner:
    """Holds the instantiated :class:`quam.proto.Protocol` objects and drives them.

    Owned by :class:`LayeredCommsProvider`. Each tick :meth:`on_tick` collects the
    periodic emissions of every protocol; on delivery
    :meth:`dispatch_delivered` routes a delivered message to the protocol(s) that
    own its ``dst`` node and returns any follow-on messages (which become **next**
    tick's emissions — they are created now and cannot be delivered this tick).

    By default (``default_wire=True`` and no explicit ``protocols``) it wires one
    :class:`C37118TelemetryProtocol` per microgrid (PMU -> PDC -> MGCC), so real
    periodic C37.118 traffic flows for the latency-classed regression check.
    A scenario may instead pass pre-built ``protocols`` or a list
    of ``(registry_name, kwargs)`` specs resolved against ``PROTOCOL_REGISTRY``.
    """

    def __init__(self, protocols: Optional[List[Protocol]] = None) -> None:
        self.protocols: List[Protocol] = list(protocols or [])
        # index: node id -> protocols that "own" it (dst routing for on_message)
        self._owner_index: Dict[str, List[Protocol]] = {}

    # -- construction ---------------------------------------------------
    def default_wire_c37118(self, net: Network, report_period_s: float = 0.1) -> None:
        """Wire one C37.118 telemetry protocol per microgrid over ``net``.

        Each microgrid streams its PMUs -> its PDC -> its MGCC. Nodes are
        discovered from the topology by role (``PMU`` / ``PDC`` / ``MGCC``), so
        this tracks whatever ``build_networked_microgrid`` produced for the feeder.
        """
        # Lazy import to avoid a comms<->proto import cycle (see module docstring / F0).
        from ..proto import C37118TelemetryProtocol
        for mg in net.microgrid_ids:
            nodes = net.nodes_in_microgrid(mg)
            pmus = [n.id for n in nodes if n.node_type == NodeType.PMU]
            pdcs = [n.id for n in nodes if n.node_type == NodeType.PDC]
            mgccs = [n.id for n in nodes if n.node_type == NodeType.MGCC]
            if not (pmus and pdcs and mgccs):
                continue
            proto = C37118TelemetryProtocol(
                pmus=pmus, pdc=pdcs[0], mgcc=mgccs[0],
                report_period_s=report_period_s,
                name=f"c37118.{mg}",
            )
            self.add(proto)

    def add(self, proto: Protocol) -> None:
        """Register a protocol and index the nodes it owns (its dst endpoints)."""
        self.protocols.append(proto)
        for node_id in _protocol_owned_nodes(proto):
            self._owner_index.setdefault(node_id, []).append(proto)

    def reindex(self) -> None:
        """Rebuild the owner index (call after mutating ``protocols`` directly)."""
        self._owner_index = {}
        for proto in self.protocols:
            for node_id in _protocol_owned_nodes(proto):
                self._owner_index.setdefault(node_id, []).append(proto)

    def reset(self) -> None:
        for proto in self.protocols:
            try:
                proto.reset()
            except Exception:
                pass

    # -- hooks ----------------------------------------------------------
    def on_tick(self, t_s: float, net: Network, world: WorldState) -> List[Message]:
        """Collect this tick's periodic emissions across all protocols."""
        out: List[Message] = []
        for proto in self.protocols:
            msgs = proto.on_tick(t_s, net, world)
            if msgs:
                out.extend(msgs)
        return out

    def dispatch_delivered(self, msg: Message, net: Network) -> List[Message]:
        """Route a delivered ``msg`` to protocols owning ``msg.dst``; collect follow-ons."""
        owners = self._owner_index.get(msg.dst)
        if not owners:
            return []
        follow: List[Message] = []
        for proto in owners:
            reacted = proto.on_message(msg, net)
            if reacted:
                follow.extend(reacted)
        return follow


def _protocol_owned_nodes(proto: Protocol) -> List[str]:
    """Best-effort set of node ids a protocol receives messages at (its dst space).

    Duck-typed against the two reference protocols:
      * C37.118 telemetry: its PDC and MGCC are message destinations.
      * GOOSE trip: the owning IED (and any explicit peers) receive trips.
    A protocol may also declare ``owned_nodes()`` -> iterable of ids; if present we
    honour it. Unknown protocols contribute nothing (they still emit via on_tick).
    """
    fn = getattr(proto, "owned_nodes", None)
    if callable(fn):
        try:
            return [str(x) for x in fn()]
        except Exception:
            return []
    owned: List[str] = []
    for attr in ("pdc", "mgcc", "ied"):
        val = getattr(proto, attr, None)
        if isinstance(val, str):
            owned.append(val)
    peers = getattr(proto, "peers", None)
    if isinstance(peers, (list, tuple)):
        owned.extend(str(p) for p in peers)
    return owned


# ---------------------------------------------------------------------------
# LayeredCommsProvider — the per-tick delivery lifecycle
# ---------------------------------------------------------------------------

class LayeredCommsProvider(CommsProvider):
    """Per-tick admit -> route -> latency/loss -> inflight -> deliver lifecycle.

    Publishes ``world.extra[DELIVERED_MESSAGES]`` (this tick's delivered set) and
    ``world.extra[COMMS_STATS]`` (empirical delivery counters), clears
    ``world.extra[MESSAGES]`` after admitting (absorbing ``BusResetProvider``),
    and writes the ``world.comms`` QoS slice via a composed
    :class:`AnalyticCommsProvider` so ``control_quality`` stays identical.
    """

    name = "comms"

    def __init__(self) -> None:
        self.rng: random.Random = random.Random()
        # QoS substreams — SEPARATE from ``self.rng`` (the comms_delivery
        # loss stream) so enabling jitter/congestion never perturbs the existing
        # loss draw order. Default RNGs until setup() re-seeds.
        self.rng_jitter: random.Random = random.Random()
        self.rng_congestion: random.Random = random.Random()
        self.rng_qos: random.Random = random.Random()  # reserved QoS substream
        self.net: Optional[Network] = None
        self.runner: ProtocolRunner = ProtocolRunner()

        # Composed analytic QoS/control-quality model (mg{i} space) — reused, not
        # forked, so the QBER -> control_quality coupling stays byte-identical.
        self.qos: AnalyticCommsProvider = AnalyticCommsProvider()

        # per-class QoS knobs (jitter/congestion) — default off/inert.
        self.qos_params: QosParams = QosParams()

        # In-flight messages: emitted but with deliver_at_ms in the future.
        self.inflight: List[Message] = []

        # Cumulative delivery counters (published each tick as COMMS_STATS).
        self._delivered_on_time: int = 0
        self._delivered_late: int = 0
        self._dropped_loss: int = 0
        # QoS counters — cumulative, deterministic per seed.
        self._dropped_congestion: int = 0
        self._delivered_late_congestion: int = 0
        self._max_link_rho: float = 0.0
        # Per-link peak utilization over the run (running max, keyed by canonical
        # link key). Populated ONLY when congestion is enabled (the pre-admit sweep
        # runs), so it stays empty on the baseline. Published as ``comms_link_rho``
        # in ``world.extra`` for the orchestrator's per-mg congestion coupling
        # — a plain ``extra`` key, no interface churn.
        self._link_rho_peak: Dict[str, float] = {}
        self._queue_delay_sum_ms: float = 0.0
        self._queue_delay_count: int = 0
        # Queue delay each congestion-dropped message was priced at when it was dropped
        # (feeds ``mean_queue_delay_with_drops_ms``; never touches the delivered-only mean).
        self._drop_queue_delay_sum_ms: float = 0.0
        self._jitter_sum_ms: float = 0.0
        self._jitter_count: int = 0

        # Config (overridable via scenario.params).
        self.n_mgs: int = 3
        self.feeder: str = "ieee13"
        self.coordination: str = "consensus"
        self.default_wire_protocols: bool = True
        self.report_period_s: float = 0.1
        # Base QBER assumed on QUANTUM_CHANNEL delivery hops when the world state
        # carries no per-link QBER for the hop's microgrid (matches analytic QoS
        # baseline). Raised by high-QBER scenarios to inflate delivery latency.
        self.quantum_base_qber: float = 0.0

        # Cache of path resolutions keyed by (origin, dst) -> (path, base_latency_ms).
        self._path_cache: Dict[Tuple[str, str], Optional[Tuple[List[str], float]]] = {}
        # Per-tick load account (rebuilt each step by the pre-admit sweep); holds
        # the priority-weighted offered load so _admit can compute rho per hop.
        self._load: Optional[LinkLoadAccount] = None
        # Optional synthetic offered load per link key (test knob):
        # ``{canonical_link_key: bytes_per_tick}`` added to the load account each
        # tick. Empty by default (inert) so it never affects the baseline.
        self._injected_offered_bytes: Dict[str, float] = {}

    # ------------------------------------------------------------------
    def setup(self, scenario, rng: random.Random) -> None:
        self.rng = rng
        self.n_mgs = int(getattr(scenario, "n_microgrids", 3))
        # ``ScenarioConfig.feeder`` is a power-domain size alias (cigre_mv, …);
        # the network builder expects an IEEE feeder anchor. Prefer an explicit
        # net feeder in params, else fall back to the builder's own default.
        params = dict(getattr(scenario, "params", {}) or {})
        self.feeder = str(params.get("net_feeder", "ieee13"))
        self.coordination = str(getattr(scenario, "coordination", "consensus"))
        self.default_wire_protocols = bool(params.get("wire_protocols", True))
        self.report_period_s = float(params.get("c37118_report_period_s", 0.1))
        self.quantum_base_qber = float(params.get("quantum_base_qber", 0.0))

        # QoS knobs (jitter/congestion) — default off/inert.
        self.qos_params = QosParams.from_params(params)
        # Optional synthetic injected offered load (test knob), only read
        # when it is a non-empty dict inside the congestion block.
        self._injected_offered_bytes = {}
        craw = params.get("congestion", None)
        if isinstance(craw, dict):
            inj = craw.get("injected_offered_bytes", None)
            if isinstance(inj, dict):
                self._injected_offered_bytes = {
                    str(k): float(v) for k, v in inj.items()
                }

        # Seed the QoS substreams from the SAME scenario seed but under
        # distinct stream tags, so their draws are reproducible and independent of
        # the ``comms_delivery`` loss stream. Derived here
        # (not passed in) exactly as the composed analytic model is seeded below.
        seed = int(getattr(scenario, "seed", 0))
        self.rng_jitter = derive_rng(seed, "comms_jitter")
        self.rng_congestion = derive_rng(seed, "comms_congestion")
        self.rng_qos = derive_rng(seed, "comms_qos")

        # Build the delivery topology once (device-id space).
        self.net = build_networked_microgrid(
            self.n_mgs, self.feeder, self.coordination,
            command_authority=str(params.get("command_authority", "cluster")),
        )

        # G8 -- IEC 62443 FR5 enforcement + the Operator enclave. Both opt-in, so
        # every pre-existing scenario is byte-identical.
        self._segmentation = _defense_arms_segmentation(params)
        self._dropped_segmentation = 0
        if _wants_operator_workstation(params):
            _add_operator_workstation(self.net)
        self._path_cache.clear()

        # Protocol runner: default-wire C37.118 unless disabled.
        self.runner = ProtocolRunner(list(params.get("protocols", []) or []))
        self.runner.reindex()
        if self.default_wire_protocols and not self.runner.protocols:
            self.runner.default_wire_c37118(self.net, self.report_period_s)

        # Reset delivery state / counters.
        self.inflight = []
        self._delivered_on_time = 0
        self._delivered_late = 0
        self._dropped_loss = 0
        self._dropped_congestion = 0
        self._delivered_late_congestion = 0
        self._max_link_rho = 0.0
        self._link_rho_peak = {}
        self._queue_delay_sum_ms = 0.0
        self._queue_delay_count = 0
        self._drop_queue_delay_sum_ms = 0.0
        self._jitter_sum_ms = 0.0
        self._jitter_count = 0
        self._load = None

        # Compose the analytic QoS model on its OWN topology (mg{i} space).
        self.qos.setup(scenario, rng)

    # ------------------------------------------------------------------
    def step(self, world: WorldState) -> None:
        if self.net is None:
            return
        now_ms = int(round(world.clock.t_s * 1000.0))
        step_ms = int(round(world.clock.step_s * 1000.0))

        # --- 0. Protocol on_tick emissions -> the bus (before admit) ---------
        proto_msgs = self.runner.on_tick(world.clock.t_s, self.net, world)
        if proto_msgs:
            bus = world.extra.setdefault(MESSAGES, [])
            bus.extend(proto_msgs)

        # --- 1. Admit new emissions: route + latency/loss + schedule ---------
        pending: List[Message] = list(world.extra.get(MESSAGES, []) or [])
        # 1a. Pre-admit load-accounting sweep: accumulate the
        # priority-weighted bytes offered on each link this tick, so 1b can
        # compute each message's queue delay / tail-drop against the TOTALS
        # (a message's congestion depends on all traffic sharing its links this
        # tick; a single interleaved sweep would be order-dependent). Skipped
        # entirely when congestion is disabled — then _load stays None and no
        # queue/drop terms are computed, preserving behaviour exactly.
        self._load = self._build_load_account(pending, world) if self.qos_params.congestion_enabled else None
        if self._load is not None:
            r = self._load.max_rho()
            if r > self._max_link_rho:
                self._max_link_rho = r
            # Per-link running-max utilization (for the per-mg congestion coupling).
            # Only touched when congestion is enabled, so the
            # baseline never populates it and ``comms_link_rho`` stays empty/inert.
            for lk_key in self._load.capacity:
                rho = self._load.rho_total(lk_key)
                if rho > self._link_rho_peak.get(lk_key, 0.0):
                    self._link_rho_peak[lk_key] = rho
        # 1b. Admit each message (route + latency/loss + QoS terms + schedule).
        for msg in pending:
            self._admit(msg, world, now_ms)
        # Clear the bus: LayeredCommsProvider owns the reset BusResetProvider did.
        world.extra[MESSAGES] = []

        # --- 2. Deliver due messages (deliver_at_ms <= now_ms) ---------------
        delivered: List[Message] = []
        still_inflight: List[Message] = []
        for msg in self.inflight:
            deliver_at = int(msg.payload.get("deliver_at_ms", now_ms))
            if deliver_at <= now_ms:
                msg.mark_delivered(deliver_at)
                if msg.status == DeliveryStatus.DELIVERED_ON_TIME:
                    self._delivered_on_time += 1
                else:  # DELIVERED_LATE
                    self._delivered_late += 1
                    # Attribute lateness to congestion when queue delay dominated
                    # the extra latency over key-wait.
                    q = float(msg.payload.get("queue_delay_ms", 0.0))
                    if q > float(msg.key_wait_ms):
                        self._delivered_late_congestion += 1
                # Accumulate realized QoS terms over delivered messages (running
                # means for COMMS_STATS); only meaningful when QoS is enabled.
                self._queue_delay_sum_ms += float(msg.payload.get("queue_delay_ms", 0.0))
                self._queue_delay_count += 1
                self._jitter_sum_ms += float(msg.payload.get("jitter_ms", 0.0))
                self._jitter_count += 1
                delivered.append(msg)
            else:
                still_inflight.append(msg)
        self.inflight = still_inflight

        # --- 3. Publish the delivered set (fresh each tick) ------------------
        world.extra[DELIVERED_MESSAGES] = delivered

        # --- 4. Protocol reactive hooks -> follow-ons for NEXT tick ----------
        follow: List[Message] = []
        for msg in delivered:
            reacted = self.runner.dispatch_delivered(msg, self.net)
            if reacted:
                follow.extend(reacted)
        if follow:
            # These are created now; they enter next tick's admit pass.
            world.extra.setdefault(MESSAGES, []).extend(follow)

        # --- 5. QoS + control-quality (composed AnalyticCommsProvider) -------
        # Writes world.comms.{link_latency_ms, link_loss, control_quality} exactly
        # as the comms provider does, so downstream power/defense read the
        # same control_quality[mg{i}]. Additionally publish empirical delivery stats.
        self.qos.step(world)
        mean_queue = (self._queue_delay_sum_ms / self._queue_delay_count
                      if self._queue_delay_count else 0.0)
        mean_jitter = (self._jitter_sum_ms / self._jitter_count
                       if self._jitter_count else 0.0)
        n_delivered = self._delivered_on_time + self._delivered_late
        n_resolved = n_delivered + self._dropped_loss + self._dropped_congestion
        n_with_drops = self._queue_delay_count + self._dropped_congestion
        world.extra[COMMS_STATS] = {
            "delivered_on_time": self._delivered_on_time,
            "delivered_late": self._delivered_late,
            "dropped_loss": self._dropped_loss,
            "inflight": len(self.inflight),
            # QoS counters; all deterministic per seed and
            # zero on the baseline (congestion off, jitter off).
            "dropped_congestion": self._dropped_congestion,
            "delivered_late_congestion": self._delivered_late_congestion,
            "max_link_rho": self._max_link_rho,
            # DELIVERED-ONLY: averages the queue delay of messages that arrived. Under
            # heavy congestion it can FALL while the network is failing, because the
            # worst-hit messages are dropped and never enter the average. Read it with
            # ``delivered_fraction`` and ``mean_queue_delay_with_drops_ms`` below.
            "mean_queue_delay_ms": mean_queue,
            "mean_jitter_ms": mean_jitter,
            # Delivered / (delivered + dropped); messages still in flight are excluded.
            # 1.0 when nothing has resolved yet.
            "delivered_fraction": (n_delivered / n_resolved) if n_resolved else 1.0,
            # Like ``mean_queue_delay_ms`` but each congestion-dropped message also counts
            # at the queue delay it was priced at when it was dropped (the model has no
            # separate drop or timeout delay). Messages lost to random link loss or a
            # missing path never queued, so they are not counted here.
            "mean_queue_delay_with_drops_ms": (
                (self._queue_delay_sum_ms + self._drop_queue_delay_sum_ms) / n_with_drops
                if n_with_drops else 0.0),
        }
        # Only published when segmentation is armed, so the baseline stats dict
        # (and everything that compares it) is byte-identical.
        if self._segmentation:
            world.extra[COMMS_STATS]["dropped_segmentation"] = self._dropped_segmentation
        # Per-link peak utilization snapshot for the orchestrator's per-mg
        # congestion coupling. A plain ``world.extra`` key
        # (no loop_keys const / no interface field). Only non-empty when congestion
        # is enabled — on the baseline this republishes an empty dict, inert.
        world.extra["comms_link_rho"] = dict(self._link_rho_peak)

    # ------------------------------------------------------------------
    # Admit pass — route one message, compute e2e latency + survival, schedule
    # ------------------------------------------------------------------
    def _admit(self, msg: Message, world: WorldState, now_ms: int) -> None:
        net = self.net
        assert net is not None

        # Resolve logical endpoints to topology node ids (mg{i} -> its MGCC).
        src = self._resolve_endpoint(msg.src)
        dst = self._resolve_endpoint(msg.dst)

        # Unknown endpoint -> drop (v1: DROPPED_LOSS "unknown_node").
        if src is None or dst is None or not net.has_node(src) or not net.has_node(dst):
            msg.mark_dropped(DeliveryStatus.DROPPED_LOSS, "unknown_node")
            self._dropped_loss += 1
            return

        # Route from the physical injection point when set & != dst; else from src
        # (verbatim v1 semantics: the forged src stays for ACL, injection node
        # determines the path).
        origin = src
        inj = msg.injection_node
        if inj is not None:
            inj_r = self._resolve_endpoint(inj)
            if inj_r is not None and net.has_node(inj_r) and inj_r != dst:
                origin = inj_r

        # G8 -- zones and conduits, enforced where a real deployment enforces
        # them: at the enclave boundary, on the PHYSICAL ingress. ``origin`` is
        # the injection node when set, i.e. where the packet actually enters the
        # network. The claimed ``msg.src`` is deliberately NOT used -- that is
        # what RBAC/ACL checks, and it is forgeable; a forged header does not
        # move a packet across a router. This decision reads only what a
        # boundary firewall can observe (ingress + destination), never
        # ``msg.is_attack`` -- AST-checked in quam.comms._selftest_segmentation.
        if self._segmentation and not _enclaves().is_permitted(origin, dst):
            msg.mark_dropped(DeliveryStatus.DROPPED_BLOCKED, "segmentation_denied")
            self._dropped_segmentation += 1
            return

        resolved = self._resolve_path(origin, dst)
        if resolved is None:
            msg.mark_dropped(DeliveryStatus.DROPPED_LOSS, "no_path")
            self._dropped_loss += 1
            return
        path, base_latency_ms = resolved

        # End-to-end latency = path latency + per-class serialization + key-wait
        # over any QUANTUM_CHANNEL hop (QBER-inflated), mirroring the analytic QoS.
        serialization_ms = self._serialization_ms(msg, path)
        key_wait_ms = self._path_key_wait_ms(path, world)

        # --- QoS terms (additive to latency, multiplicative to survival) ---
        # queue_delay_ms + jitter_ms fold into e2e_ms; congestion tail-drop folds
        # into survive. All are 0 / 1.0 when their knobs are off (QosParams
        # defaults), and jitter/congestion draw from SEPARATE substreams, so the
        # baseline e2e_ms/survive/loss-draw are byte-identical to the no-QoS model.
        queue_delay_ms_total, cong_survive, max_rho = self._congestion_terms(msg, path)
        jitter_total = self._jitter_terms(path)

        # QSDC/KAK's 3-channel-pass latency penalty (2 EXTRA
        # traversals beyond the 1 this comms model already prices in), read
        # from an existing payload key ``kak_extra_latency_ms`` that ONLY
        # QSDCKakProtocol-transmitted messages ever set (see
        # ``quam/proto/quantum/qsdc_kak.py``). Every other message's payload
        # lacks this key, so ``.get(..., 0.0)`` is 0.0 and ``e2e_ms`` is
        # byte-identical to earlier behavior for all non-KAK traffic.
        kak_extra_latency_ms = float((msg.payload or {}).get("kak_extra_latency_ms", 0.0))

        e2e_ms = (
            base_latency_ms + serialization_ms + queue_delay_ms_total
            + jitter_total + key_wait_ms + kak_extra_latency_ms
        )

        # Path survival = prod(1 - hop loss) combined with class intrinsic
        # reliability and the priority-weighted congestion survival.
        survive = self._path_survival(path)
        survive *= self._class_reliability(msg)
        # 1) Intrinsic loss Bernoulli — UNCHANGED stream/order (self.rng =
        # comms_delivery). Drawn first, exactly as before, so the loss sequence
        # is preserved regardless of whether congestion is enabled.
        drop_p = 1.0 - survive
        if self.rng.random() < drop_p:
            msg.mark_dropped(DeliveryStatus.DROPPED_LOSS, "link_loss")
            self._dropped_loss += 1
            return
        # 2) Congestion tail-drop Bernoulli — SEPARATE substream (comms_congestion),
        # only drawn when congestion is enabled and the path can drop (cong_survive
        # < 1), so it never advances on the baseline.
        if cong_survive < 1.0:
            if self.rng_congestion.random() < (1.0 - cong_survive):
                msg.mark_dropped(DeliveryStatus.DROPPED_LOSS, "congestion")
                self._dropped_congestion += 1
                self._drop_queue_delay_sum_ms += float(queue_delay_ms_total)
                return

        # Stamp deadline from the message class if unset (protocol messages already
        # carry it via MessageClass.stamp; threat messages carry their own).
        if not msg.deadline_ms:
            # Lazy import to avoid a comms<->proto import cycle (see module docstring / F0).
            from ..proto import message_class_of
            mc = message_class_of(msg)
            if mc is not None:
                msg.deadline_ms = int(mc.max_latency_ms)

        # Record routing outcome + key-wait breakdown (for tracing/metrics parity).
        msg.key_wait_ms = int(round(key_wait_ms))
        msg.payload = msg.payload or {}
        msg.payload["net_path_hops"] = max(0, len(path) - 1)
        # CRITICAL cross-module contract: the routed node list, so the
        # privacy observer can reconstruct which real links carried the message.
        # Kept a plain list of ids (JSON-friendly).
        msg.payload["net_path"] = list(path)
        # QoS breakdown on the message payload (new keys, not schema
        # fields — avoids threats/defenses churn).
        msg.payload["queue_delay_ms"] = queue_delay_ms_total
        msg.payload["jitter_ms"] = jitter_total
        msg.payload["max_link_rho"] = max_rho
        msg.payload["deliver_at_ms"] = now_ms + int(round(e2e_ms))
        self.inflight.append(msg)

    # ------------------------------------------------------------------
    # Endpoint / path helpers
    # ------------------------------------------------------------------
    def _resolve_endpoint(self, endpoint: Optional[str]) -> Optional[str]:
        """Map a logical endpoint to a topology node id.

        ``mg{i}`` (threat/whole-microgrid addressing) -> its ``mgcc.mg{i}`` node
        (the microgrid's network attachment point). Device ids pass through. An
        already-valid node id is returned as-is.
        """
        if endpoint is None:
            return None
        net = self.net
        assert net is not None
        s = str(endpoint)
        if net.has_node(s):
            return s
        # bare mg{i} -> its MGCC
        if s.startswith("mg") and s[2:].isdigit():
            mc = mgcc_node(s)
            return mc if net.has_node(mc) else None
        return None

    def _resolve_path(self, origin: str, dst: str) -> Optional[Tuple[List[str], float]]:
        """Cached latency-weighted shortest path + its summed base latency."""
        key = (origin, dst)
        if key in self._path_cache:
            return self._path_cache[key]
        net = self.net
        assert net is not None
        path = net.shortest_path(origin, dst, weight="latency_ms")
        result: Optional[Tuple[List[str], float]]
        if not path:
            result = None
        else:
            result = (path, float(net.path_latency_ms(path)))
        self._path_cache[key] = result
        return result

    def _path_survival(self, path: List[str]) -> float:
        """prod(1 - hop loss) over the path links (intrinsic link loss only)."""
        net = self.net
        assert net is not None
        survive = 1.0
        for u, v in zip(path, path[1:]):
            lk = net.link(u, v)
            if lk is None:
                return 0.0
            survive *= (1.0 - float(lk.loss))
        return survive

    def _serialization_ms(self, msg: Message, path: List[str]) -> float:
        """Per-hop store-and-forward serialization of the payload (size/bandwidth).

        Mirrors v1 ``prop_ms`` serialization term: ``size_bytes / bandwidth * 1000``
        summed per hop. Sub-millisecond for the small control/telemetry frames
        modelled here, but included so a large frame on a slow link shows up.
        """
        net = self.net
        assert net is not None
        size_bits = float(max(0, msg.size_bytes)) * 8.0
        total = 0.0
        for u, v in zip(path, path[1:]):
            lk = net.link(u, v)
            if lk is None or lk.bandwidth_bps <= 0.0:
                continue
            total += (size_bits / float(lk.bandwidth_bps)) * 1000.0
        return total

    # ------------------------------------------------------------------
    # QoS: load accounting + congestion + jitter
    # ------------------------------------------------------------------
    def _build_load_account(
        self, pending: List[Message], world: WorldState
    ) -> LinkLoadAccount:
        """Pre-admit sweep: accumulate per-link priority-weighted offered load.

        For each pending message this tick, resolve its routed path (reusing the
        cached endpoint/path resolution the admit pass uses) and add its
        ``size_bytes`` under its ``priority`` onto every hop's link key. The
        resulting :class:`~quam.comms.qos.LinkLoadAccount` lets
        :meth:`_congestion_terms` compute each message's priority-weighted
        utilization (a message sees only equal-or-higher-priority load on a hop),
        which is what makes a low-priority flood degrade bulk control while GOOSE
        stays crisp. Plus any scenario-injected synthetic offered
        bytes (``params["congestion"]["injected_offered_bytes"]``, a unit-test
        knob) are added at the highest priority so they contend with
        everything.
        """
        net = self.net
        assert net is not None
        acc = LinkLoadAccount(
            step_s=float(world.clock.step_s),
            priority_weighted=self.qos_params.priority_weighted,
        )
        for msg in pending:
            path = self._path_for(msg)
            if not path:
                continue
            size = float(max(0, msg.size_bytes))
            prio = int(msg.priority)
            for u, v in zip(path, path[1:]):
                lk = net.link(u, v)
                if lk is None:
                    continue
                acc.add(lk.key(), size, prio, float(lk.bandwidth_bps))
        # Synthetic injected load (test knob) — bytes with no message, added to a
        # given link key at top priority so they contend with everything.
        if self._injected_offered_bytes:
            for lk_key, bytes_per_tick in self._injected_offered_bytes.items():
                # Capacity is discovered from the topology if the key matches a
                # real link; otherwise a nominal 1e6 bps keeps rho meaningful.
                bw = self._link_bw_for_key(str(lk_key))
                acc.add(str(lk_key), float(bytes_per_tick), 10 ** 6, bw)
        return acc

    def _congestion_terms(
        self, msg: Message, path: List[str]
    ) -> Tuple[float, float, float]:
        """Return (queue_delay_ms_total, congestion_survive, max_link_rho) for a msg.

        Sums the per-hop analytic queue delay (:func:`queue_delay_ms`) over the
        path and the per-hop tail-drop survival (product of ``1 - drop_p``), each
        evaluated at the message's **priority-weighted** utilization on that hop.
        Returns ``(0.0, 1.0, 0.0)`` when congestion is disabled or no load account
        was built, so the baseline latency/survival are untouched.
        """
        if not self.qos_params.congestion_enabled or self._load is None:
            return 0.0, 1.0, 0.0
        net = self.net
        assert net is not None
        acc = self._load
        prio = int(msg.priority)
        size = float(max(0, msg.size_bytes))
        q_total = 0.0
        survive = 1.0
        max_rho = 0.0
        for u, v in zip(path, path[1:]):
            lk = net.link(u, v)
            if lk is None:
                continue
            lk_key = lk.key()
            rho_seen = acc.rho_seen(lk_key, prio)
            serial_ms = serialization_hop_ms(size, float(lk.bandwidth_bps))
            q_total += queue_delay_ms(serial_ms, rho_seen, self.qos_params)
            survive *= (1.0 - congestion_drop_p(rho_seen, self.qos_params))
            r = acc.rho_total(lk_key)
            if r > max_rho:
                max_rho = r
        return q_total, survive, max_rho

    def _jitter_terms(self, path: List[str]) -> float:
        """Sum one-sided per-hop jitter over the path (0.0 when jitter disabled).

        Draws from the dedicated ``comms_jitter`` substream, in hop order, and
        only when jitter is enabled (:func:`jitter_ms` does not touch the RNG
        otherwise), so the jitter draw sequence never advances on the baseline.
        """
        if not self.qos_params.jitter_enabled:
            return 0.0
        net = self.net
        assert net is not None
        total = 0.0
        for u, v in zip(path, path[1:]):
            lk = net.link(u, v)
            if lk is None:
                continue
            total += jitter_ms(lk, self.rng_jitter, self.qos_params)
        return total

    def _path_for(self, msg: Message) -> Optional[List[str]]:
        """Resolve a message's routed node path exactly as :meth:`_admit` does.

        Shared by the pre-admit load sweep and (implicitly) the admit pass via the
        same cache, so load accounting and delivery agree on paths. Returns
        ``None`` if endpoints/path are unresolvable (that message contributes no
        load and will be dropped in admit).
        """
        net = self.net
        assert net is not None
        src = self._resolve_endpoint(msg.src)
        dst = self._resolve_endpoint(msg.dst)
        if src is None or dst is None or not net.has_node(src) or not net.has_node(dst):
            return None
        origin = src
        inj = msg.injection_node
        if inj is not None:
            inj_r = self._resolve_endpoint(inj)
            if inj_r is not None and net.has_node(inj_r) and inj_r != dst:
                origin = inj_r
        resolved = self._resolve_path(origin, dst)
        if resolved is None:
            return None
        return resolved[0]

    def _link_bw_for_key(self, lk_key: str) -> float:
        """Bandwidth (bps) for a canonical ``"a|b"`` link key; 1e6 fallback.

        Used only for synthetic injected-load keys (test knob) so their rho is
        meaningful; real links resolve their true bandwidth.
        """
        net = self.net
        if net is not None:
            parts = lk_key.split("|")
            if len(parts) == 2:
                lk = net.link(parts[0], parts[1])
                if lk is not None and lk.bandwidth_bps > 0.0:
                    return float(lk.bandwidth_bps)
        return 1_000_000.0

    def _path_key_wait_ms(self, path: List[str], world: WorldState) -> float:
        """Key-agreement wait over QUANTUM_CHANNEL hops, via the reused QoS curve.

        For each ``QUANTUM_CHANNEL`` hop we take the QBER for the hop's microgrid
        (from ``world.quantum.link_qber`` if present for that mg, else the scenario
        ``quantum_base_qber``) and run it through the composed
        :meth:`AnalyticCommsProvider._key_wait_ms` — the *same* key-wait curve the
        analytic QoS model uses, so delivery latency and control-quality degrade
        together under high QBER.
        """
        net = self.net
        assert net is not None
        total = 0.0
        for u, v in zip(path, path[1:]):
            lk = net.link(u, v)
            if lk is None or lk.link_type != LinkType.QUANTUM_CHANNEL:
                continue
            qber = self._hop_qber(u, v, world)
            total += self.qos._key_wait_ms(qber)
        return total

    def _hop_qber(self, u: str, v: str, world: WorldState) -> float:
        """QBER for a quantum hop: max over the two endpoints' microgrid QBER.

        The analytic QoS model keys QBER by its own mgcc-topology link ids
        (mg{i} space). Here we reduce each hop endpoint to its owning microgrid and
        read that microgrid's link QBER from ``world.quantum.link_qber`` (keyed by
        ``quam.comms.network.link_key`` over ``mg{i}`` ids). If no per-link QBER is
        present we fall back to the scenario base.
        """
        qmap: Dict[str, float] = dict(getattr(world.quantum, "link_qber", {}) or {})
        best = self.quantum_base_qber
        for node in (u, v):
            mg = microgrid_of(node)
            if mg is None:
                continue
            # any recorded QBER touching this microgrid's mg-space links
            for lk_key, q in qmap.items():
                if mg in str(lk_key).split("|") or mg in str(lk_key).split("-"):
                    if q > best:
                        best = float(q)
        return best

    def _class_reliability(self, msg: Message) -> float:
        """Intrinsic reliability of the message's class (1.0 unless declared).

        Message classes carry no explicit reliability field today, so this is a
        pass-through (1.0). Kept as a seam so a class-level reliability can combine
        with path survival without touching the lifecycle.
        """
        return 1.0

    # ------------------------------------------------------------------
    def describe(self) -> Dict[str, Any]:
        """Small introspection dict (backend + wiring) for metrics/regression."""
        return {
            "backend": "layered",
            "n_mgs": self.n_mgs,
            "feeder": self.feeder,
            "coordination": self.coordination,
            "n_protocols": len(self.runner.protocols),
            "nodes": len(self.net) if self.net is not None else 0,
        }


__all__ = ["LayeredCommsProvider", "ProtocolRunner"]
