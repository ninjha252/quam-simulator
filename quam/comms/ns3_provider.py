"""Interim in-repo, ns-3-informed comms backend (Task 1, T1a — the foundation).

``Ns3CommsProvider`` is an **opt-in** (``params["comms_backend"] == "ns3"``) sibling
of :class:`~quam.comms.delivery.LayeredCommsProvider`. It honours the *identical*
emit -> route -> deliver contract (same ``world.extra[DELIVERED_MESSAGES]`` /
``COMMS_STATS`` / ``comms_link_rho`` publications, the same composed
``AnalyticCommsProvider`` QoS/``control_quality`` slice, the same
``inflight``/``deliver_at_ms`` semantics), so **every downstream layer — power,
quantum, defense, all quantum primitives — is untouched**. Absent the opt-in the
scenario constructs the plain ``LayeredCommsProvider`` verbatim, so
``python3 -m quam.scenarios.regression`` stays byte-identical (the same additive/
opt-in discipline every QuAM stage uses).

Why it exists
-------------
A real, fully-local ns-3/HELICS co-simulation is **not runnable in this environment**
(the canonical ``helics-ns3`` glue needs a from-source, version-pinned ns-3.35 build,
not a package). So the build is **staged**: this interim, zero-dependency,
in-process "ns-3-informed" packet model comes FIRST — it lets us design and validate
the exact seam, boundary payload and metrics contract the real HELICS federate will
later reuse behind the identical interface, *without* the build risk. The real
federate (``requestTime`` barrier to an ``helics-ns3`` process) is the staged-second,
off-laptop backend (T1f design deliverable).

The fidelity delta over the analytic base
-----------------------------------------
The base :class:`LayeredCommsProvider` already models congestion, but as a
**stateless, per-tick closed-form** ``rho`` (``qos.queue_delay_ms`` /
``congestion_drop_p``, evaluated fresh each tick from that tick's offered load —
``delivery.py:677-710``). A real router queue has **memory**: a drop-tail buffer
whose backlog carries across ticks. This backend replaces the closed form with an
explicit **persistent per-link, per-priority drop-tail queue** advanced one tick at a
time:

* **arrivals** — this tick's offered bytes per link (the pre-admit load sweep the
  base already computes) are enqueued into per-priority buckets;
* **service** — each link drains ``bandwidth * step_s`` bytes per tick, **highest
  priority first** (a strict-priority-queuing analogue, so protection/GOOSE traffic
  is serviced ahead of bulk and stays crisp — the property the base's priority-
  weighting also gives, preserved here);
* **drop-tail** — when the standing backlog exceeds the buffer, the excess is dropped
  from the **lowest** priority first (tail-drop hits bulk, protects protection);
* **queue delay** — a priority-``p`` frame waits behind the equal-or-higher-priority
  backlog **standing in the queue** (``bytes_ahead / service_rate``), not a
  memoryless formula.

The consequence, and the reason the four ns-3-enabled attacks (Industroyer relay
UDP-flood DoS, protocol-flood DoS, Maroochy jamming) layer on THIS and not the base:
a **sustained** flood accumulates backlog toward buffer **saturation over several
ticks (congestion collapse)** and then **drains gradually** when it stops — behaviour
a single-tick closed form structurally cannot represent. T1a proves exactly this
(``_selftest_ns3_backend``): under the ns-3 backend a sustained link flood grows the
queue delay tick-over-tick and eventually tail-drops, where the analytic backend
gives the same congestion every tick with no memory.

A minimal per-node **protocol/device state** hook (``self.node_state``) is carried so
the later attacks can flip a device "unresponsive" (SIPROTEC flood) or mark a session
state; it is empty/inert in T1a.

Cited vs project-own
--------------------
The drop-tail buffer default is ``ns3::DropTailQueue``'s default ``MaxSize`` of **100
packets** (ns-3 model library, ``QueueBase``/``DropTailQueue``) at the standard
Ethernet **MTU 1500 B** (IEEE 802.3 / RFC 894) -> 150 000 B, overridable via
``params["ns3"]``. The strict-priority service + tail-drop discipline models
IEEE 802.1Q PCP priority queuing, as the base's priority-weighting already does. The
queue is a fluid per-tick M/D/1-style drain (deterministic service), the same
analytic-distillation choice ``quam.comms.qos`` makes — no DES, no SimPy, no ns-3
process, zero new dependencies.
"""
from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Optional, Tuple

from ..core.interfaces import WorldState
from ..core.loop_keys import JAMMED_LINKS, NS3_STATS
from .delivery import LayeredCommsProvider
from .messages import Message
from .qos import LinkLoadAccount, QosParams

# --- Cited defaults (see module docstring) ---
# ns3::DropTailQueue default MaxSize = 100 packets; standard Ethernet MTU = 1500 B.
_NS3_DROPTAIL_MAX_PACKETS: int = 100
_NS3_MTU_BYTES: int = 1500


class Ns3CommsProvider(LayeredCommsProvider):
    """Layered delivery with a persistent, ns-3-informed drop-tail packet queue.

    Drop-in for :class:`LayeredCommsProvider` (same ``name = "comms"``, same
    published artifacts), selected only by ``params["comms_backend"] == "ns3"``.
    Overrides just the congestion computation: a per-link, per-priority queue whose
    backlog **persists across ticks**, replacing the base's stateless closed-form
    ``rho``. Everything else (routing, per-hop loss, key-wait, jitter, the composed
    analytic ``control_quality`` slice, the protocol runner, ``inflight`` scheduling)
    is inherited unchanged.
    """

    def __init__(self) -> None:
        super().__init__()
        # Persistent per-link drop-tail queue: link_key -> {priority -> backlog_bytes}.
        # Carried ACROSS ticks (the ns-3 fidelity delta). Empty until setup().
        self._q_backlog: Dict[str, Dict[int, float]] = {}
        # Per-link service capacity (bytes/tick) and this-tick derived caches,
        # refreshed by _advance_queue each tick.
        self._q_service: Dict[str, float] = {}
        self._q_drop_frac: Dict[str, Dict[int, float]] = {}
        # PERSISTENT per-link service-capacity cache so an idle-after-flood link can
        # still be drained on ticks where it carries no arrivals (see _advance_queue).
        self._q_capacity_cache: Dict[str, float] = {}
        # Drop-tail buffer size (bytes), from cited ns-3 defaults (overridable).
        self._q_buffer_bytes: float = float(_NS3_DROPTAIL_MAX_PACKETS * _NS3_MTU_BYTES)
        self._q_step_ms: float = 1000.0
        # Cumulative ns-3 queue counters (published as NS3_STATS each tick).
        self._ns3_bytes_offered: float = 0.0
        self._ns3_bytes_dropped_overflow: float = 0.0
        self._ns3_peak_backlog_bytes: float = 0.0
        self._ns3_peak_queue_delay_ms: float = 0.0
        # Minimal per-node protocol/device state hook for the later attacks
        # (Industroyer/TRITON/Maroochy). Empty/inert in T1a.
        self.node_state: Dict[str, Dict[str, Any]] = {}
        # T1d RF jamming: link keys currently jammed (read per-tick from world.extra
        # [JAMMED_LINKS]). Empty -> no-op (byte-identical). A frame whose routed path
        # crosses a jammed link is dropped regardless of priority (physical medium denial).
        self._jammed_links: set = set()
        self._ns3_jam_dropped: int = 0

    # ------------------------------------------------------------------ #
    def setup(self, scenario, rng) -> None:
        super().setup(scenario, rng)
        params: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        ns3_cfg = params.get("ns3", None)
        ns3_cfg = ns3_cfg if isinstance(ns3_cfg, dict) else {}
        buf_pkts = int(ns3_cfg.get("buffer_packets", _NS3_DROPTAIL_MAX_PACKETS))
        mtu = int(ns3_cfg.get("mtu_bytes", _NS3_MTU_BYTES))
        self._q_buffer_bytes = float(max(1, buf_pkts) * max(1, mtu))

        # Force the congestion path ON so the base pre-admit sweep + _congestion_terms
        # fire (this backend's queue REPLACES the closed form inside those hooks).
        # Preserve any scenario-set jitter; only flip congestion_enabled.
        self.qos_params = dataclasses.replace(self.qos_params, congestion_enabled=True)

        # Reset persistent queue + counters.
        self._q_backlog = {}
        self._q_service = {}
        self._q_drop_frac = {}
        self._q_capacity_cache = {}
        self._ns3_bytes_offered = 0.0
        self._ns3_bytes_dropped_overflow = 0.0
        self._ns3_peak_backlog_bytes = 0.0
        self._ns3_peak_queue_delay_ms = 0.0
        self.node_state = {}
        self._jammed_links = set()
        self._ns3_jam_dropped = 0

    # ------------------------------------------------------------------ #
    def step(self, world: WorldState) -> None:
        # Base step advances the queue (via our _build_load_account override) and
        # runs the full admit->deliver lifecycle using our _congestion_terms.
        self._q_step_ms = float(world.clock.step_s) * 1000.0
        # T1d: snapshot this tick's jammed-link set (empty -> no-op / byte-identical).
        raw = world.extra.get(JAMMED_LINKS, None)
        self._jammed_links = set(raw) if raw else set()
        super().step(world)
        world.extra[NS3_STATS] = self._ns3_snapshot()

    # ------------------------------------------------------------------ #
    # Pre-admit sweep: build the per-tick offered account (reuse the base), then
    # advance the PERSISTENT backlog by one tick before any message is admitted.
    # ------------------------------------------------------------------ #
    def _build_load_account(
        self, pending: List[Message], world: WorldState
    ) -> LinkLoadAccount:
        acc = super()._build_load_account(pending, world)
        self._advance_queue(acc, float(world.clock.step_s))
        return acc

    def _advance_queue(self, acc: LinkLoadAccount, step_s: float) -> None:
        """Advance every link's drop-tail queue by one tick.

        For each link: drain last tick's residual backlog by ``service`` bytes
        (highest priority first), enqueue this tick's arrivals per priority, then
        tail-drop any overflow from the lowest priority up. Caches the standing
        backlog and per-priority overflow fraction that ``_congestion_terms`` reads.

        Crucially the advanced set is the UNION of {links offered this tick} and
        {links still carrying backlog}: a link that saturated during a flood and
        then goes IDLE (zero arrivals) must keep draining its standing backlog, so
        the queue has memory in BOTH directions (accumulate under load, drain when
        the load stops -- the congestion-collapse-then-recovery the ns-3 attacks
        exploit). Idle links derive their service from the persistent capacity cache
        populated whenever the link last carried traffic.
        """
        self._q_drop_frac = {}
        tick_offered = 0.0
        tick_dropped = 0.0
        peak_backlog = self._ns3_peak_backlog_bytes
        # Refresh the persistent per-link service capacity from this tick's account.
        for link_key, capacity in acc.capacity.items():
            self._q_capacity_cache[link_key] = float(capacity)
        # Advance offered-this-tick links AND any link still holding backlog (so an
        # idle-after-flood link drains). Sorted for deterministic accounting.
        link_keys = sorted(set(acc.capacity.keys()) | set(self._q_backlog.keys()))
        for link_key in link_keys:
            service = float(self._q_capacity_cache.get(link_key, 0.0))
            self._q_service[link_key] = service

            # 1. Drain the residual backlog, strict priority (high first).
            backlog = self._q_backlog.setdefault(link_key, {})
            remaining = service
            for prio in sorted(backlog.keys(), reverse=True):
                if remaining <= 0.0:
                    break
                drained = min(backlog[prio], remaining)
                backlog[prio] -= drained
                remaining -= drained

            # 2. Enqueue this tick's arrivals per priority (empty for idle links).
            arrivals = acc._by_prio.get(link_key, {})  # link_key -> {prio: bytes}
            for prio, bytes_p in arrivals.items():
                b = float(max(0.0, bytes_p))
                backlog[prio] = backlog.get(prio, 0.0) + b
                tick_offered += b

            # 3. Tail-drop overflow beyond the buffer, lowest priority first.
            drop_frac: Dict[int, float] = {}
            total = sum(backlog.values())
            overflow = total - self._q_buffer_bytes
            if overflow > 0.0:
                for prio in sorted(backlog.keys()):  # low priority dropped first
                    if overflow <= 0.0:
                        break
                    have = backlog[prio]
                    if have <= 0.0:
                        continue
                    dropped = min(have, overflow)
                    backlog[prio] = have - dropped
                    overflow -= dropped
                    tick_dropped += dropped
                    if have > 0.0:
                        drop_frac[prio] = dropped / have
            self._q_drop_frac[link_key] = drop_frac

            # Prune empty buckets; drop a fully-drained link entirely so it stops
            # being advanced (and stops showing phantom backlog in NS3_STATS).
            for prio in [p for p, b in backlog.items() if b <= 1e-9]:
                del backlog[prio]
            if not backlog:
                del self._q_backlog[link_key]
                cur = 0.0
            else:
                cur = sum(backlog.values())
            if cur > peak_backlog:
                peak_backlog = cur

        self._ns3_bytes_offered += tick_offered
        self._ns3_bytes_dropped_overflow += tick_dropped
        self._ns3_peak_backlog_bytes = peak_backlog

    # ------------------------------------------------------------------ #
    # Congestion terms from the PERSISTENT queue (replaces the closed form).
    # ------------------------------------------------------------------ #
    def _congestion_terms(
        self, msg: Message, path: List[str]
    ) -> Tuple[float, float, float]:
        """(queue_delay_ms_total, congestion_survive, max_link_rho) from the queue.

        Queue delay a priority-``p`` frame sees on a hop = the equal-or-higher
        priority backlog standing ahead of it, divided by the link's service rate
        (``bytes_ahead / service * step_ms``). Congestion survival = product over
        hops of ``1 - drop_frac[p]`` (the tail-drop the frame's priority suffered
        this tick). ``max_link_rho`` mirrors the base (unweighted per-tick offered).
        """
        net = self.net
        if net is None or self._load is None:
            return 0.0, 1.0, 0.0
        # T1d RF jamming: if any hop on the routed path is jammed, the frame is denied
        # by the physical medium REGARDLESS of priority (a jammer floods the RF channel;
        # strict-priority L2 queuing cannot protect a high-priority frame from it). Guarded
        # on a non-empty jam set, so an unjammed run is byte-identical to plain T1a.
        if self._jammed_links:
            for u, v in zip(path, path[1:]):
                lk = net.link(u, v)
                if lk is not None and lk.key() in self._jammed_links:
                    self._ns3_jam_dropped += 1
                    return 0.0, 0.0, 0.0   # survive=0 -> dropped in _admit (all priorities)
        acc = self._load
        prio = int(msg.priority)
        q_total = 0.0
        survive = 1.0
        max_rho = 0.0
        for u, v in zip(path, path[1:]):
            lk = net.link(u, v)
            if lk is None:
                continue
            lk_key = lk.key()
            service = self._q_service.get(lk_key, 0.0)
            backlog = self._q_backlog.get(lk_key, {})
            if service > 0.0 and backlog:
                # Equal-or-higher-priority bytes standing ahead of this frame.
                bytes_ahead = sum(b for p, b in backlog.items() if p >= prio)
                if bytes_ahead > 0.0:
                    hop_delay = (bytes_ahead / service) * self._q_step_ms
                    q_total += hop_delay
                    if hop_delay > self._ns3_peak_queue_delay_ms:
                        self._ns3_peak_queue_delay_ms = hop_delay
            drop_frac = self._q_drop_frac.get(lk_key, {}).get(prio, 0.0)
            if drop_frac > 0.0:
                survive *= (1.0 - min(1.0, drop_frac))
            r = acc.rho_total(lk_key)
            if r > max_rho:
                max_rho = r
        return q_total, survive, max_rho

    # ------------------------------------------------------------------ #
    def _ns3_snapshot(self) -> Dict[str, Any]:
        """Per-tick NS3_STATS snapshot (a dict value; ignored by numeric batch agg)."""
        cur_backlog = 0.0
        n_links_backlogged = 0
        for backlog in self._q_backlog.values():
            s = sum(backlog.values())
            cur_backlog += s
            if s > 1e-9:
                n_links_backlogged += 1
        return {
            "backend": "ns3",
            "buffer_bytes": self._q_buffer_bytes,
            "cur_backlog_bytes": cur_backlog,
            "links_backlogged": n_links_backlogged,
            "peak_backlog_bytes": self._ns3_peak_backlog_bytes,
            "peak_queue_delay_ms": self._ns3_peak_queue_delay_ms,
            "bytes_offered": self._ns3_bytes_offered,
            "bytes_dropped_overflow": self._ns3_bytes_dropped_overflow,
            "jammed_links": len(self._jammed_links),
            "jam_dropped": self._ns3_jam_dropped,
        }

    # ------------------------------------------------------------------ #
    def describe(self) -> Dict[str, Any]:
        d = super().describe()
        d["backend"] = "ns3"
        d["ns3_buffer_bytes"] = self._q_buffer_bytes
        return d


__all__ = ["Ns3CommsProvider"]
