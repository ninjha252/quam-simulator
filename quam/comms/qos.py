"""Per-class QoS depth for the layered comms model.

This module holds the **pure, testable QoS physics** that
:class:`~quam.comms.delivery.LayeredCommsProvider` folds into its admit pass:

* **Deterministic one-sided jitter** (``[0, jitter_ms]`` per hop) — matches the
  v1 ``randint(0, jitter_ms)`` draw and the ``E[jitter]=jitter_ms/2`` closed form
  in :mod:`quam.comms.network`. One-sided keeps ``e2e_ms`` monotone ``>= base``.
* **Analytic queue delay** — a load-dependent, bounded M/M/1-style waiting time
  ``serialization_hop_ms * rho / (1 - min(rho, rho_cap))``. No DES, no SimPy, no
  new deps: the same analytic-distillation choice :mod:`quam.comms.network`
  already made for the analytic backend. At ``rho -> 0`` it is ~0 (reduces to
  today); near ``rho -> 1`` it diverges toward the cap.
* **Priority-weighted congestion** — a message of priority ``p`` sees only the
  offered load from **equal-or-higher-priority** traffic on each hop this tick,
  i.e. ``rho_seen = load(prio >= p) / capacity``. So GOOSE (100) / SV (90) see
  ~only their own load and stay crisp even under a DNP3 (40) flood, while the
  DNP3 bulk traffic queues behind everything. This is the analytic analogue of
  strict priority queuing / IEEE 802.1Q PCP and is the mechanism that makes a
  congestion attack **degrade bulk control while protection stays on-time**.
* **Tail-drop under saturation** — when a hop's priority-weighted ``rho`` exceeds
  ``drop_threshold`` the excess is dropped with probability
  ``clamp((rho - drop_threshold) / drop_span, 0, max_drop)``.

Design rationale: the delivery
lifecycle in ``delivery.py`` is already dense and well tested, so the new physics
lives here as dataclasses + free functions with **no** ``WorldState`` coupling and
no ``quam.net`` import beyond ``Link`` typing — unit-testable in isolation exactly
as :mod:`quam.comms.network` is.

**Back-compat contract (hard gate).** Every knob defaults **off / inert**:

* :attr:`QosParams.jitter_enabled` = ``False`` (zero extra jitter),
* :attr:`QosParams.congestion_enabled` = ``False`` (no queue delay, no tail-drop).

With both off, :func:`jitter_ms` returns ``0.0``, :func:`queue_delay_ms` returns
``0.0`` and :func:`congestion_drop_p` returns ``0.0`` — so ``e2e_ms`` and
``survive`` in the delivery provider reduce to their values byte-for-byte
and ``python3 -m quam.scenarios.regression`` stays 16/16.

Pure Python, no third-party dependencies.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, Iterable, Optional, Tuple

if TYPE_CHECKING:  # annotations only — no runtime dependency on quam.net
    from ..net.components import Link


# ---------------------------------------------------------------------------
# Per-tier jitter defaults (mirror quam.comms.network.LINK_TIERS jitter values).
# ---------------------------------------------------------------------------
# Used by the builder to populate ``Link.params["jitter_ms"]`` and as a fallback
# in :func:`hop_jitter_magnitude_ms` when a link carries no explicit value. Keeps
# the delivery-topology jitter physically consistent with the analytic mg-space
# model without importing it here.
TIER_JITTER_MS: Dict[str, float] = {
    "backbone": 2.0,
    "feeder": 5.0,
    "lateral": 10.0,
    "tie": 15.0,
}


# ---------------------------------------------------------------------------
# QoS parameters (read from scenario.params by the delivery provider)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class QosParams:
    """Tunable knobs for the QoS model — **all default off / inert**.

    Read from ``scenario.params`` by
    :meth:`~quam.comms.delivery.LayeredCommsProvider.setup` via
    :meth:`from_params`. With the defaults below, jitter and congestion are
    entirely disabled, so the delivery numbers are identical to a model without QoS.

    Attributes
    ----------
    jitter_enabled:
        Master switch for per-hop jitter. When ``False`` (default),
        :func:`jitter_ms` returns ``0.0`` regardless of per-link ``jitter_ms``,
        preserving latency exactly.
    jitter_scale:
        Multiplier on the per-link jitter magnitude (1.0 = the link's declared
        ``params["jitter_ms"]``). Lets a scenario dial jitter up/down without
        editing the topology.
    congestion_enabled:
        Master switch for the whole queuing/bandwidth/tail-drop model. When
        ``False`` (default), :func:`queue_delay_ms` and :func:`congestion_drop_p`
        both return ``0.0``, so ``e2e_ms``/``survive`` reduce to the no-QoS values.
    rho_cap:
        Upper bound on utilization used in the queue-delay denominator, bounding
        the ``1/(1-rho)`` blow-up (M/M/1 diverges at rho=1). Default 0.98.
    rho_epsilon:
        Floor on ``1 - min(rho, rho_cap)`` to avoid division by zero. Default
        0.02 (so the effective denominator is >= 0.02).
    drop_threshold:
        Priority-weighted utilization above which tail-drop begins (offered load
        exceeds capacity). Default 1.0.
    drop_span:
        Utilization span over which the tail-drop probability ramps from 0 to
        ``max_drop`` (drop_p reaches max_drop at rho = drop_threshold + drop_span).
        Default 1.0.
    max_drop:
        Ceiling on the per-hop congestion tail-drop probability. Default 0.95
        (never a certain drop, matching the analytic loss clamps elsewhere).
    priority_weighted:
        When ``True`` (default), a message sees only equal-or-higher-priority
        offered load on each hop (strict-priority queuing analogue). When
        ``False``, every message sees the full offered load (a plain shared
        queue) — a knob for ablation, not the default.
    """

    jitter_enabled: bool = False
    jitter_scale: float = 1.0
    congestion_enabled: bool = False
    rho_cap: float = 0.98
    rho_epsilon: float = 0.02
    drop_threshold: float = 1.0
    drop_span: float = 1.0
    max_drop: float = 0.95
    priority_weighted: bool = True

    @property
    def enabled(self) -> bool:
        """True if any QoS term is active (jitter or congestion)."""
        return bool(self.jitter_enabled or self.congestion_enabled)

    @classmethod
    def from_params(cls, params: Optional[Dict]) -> "QosParams":
        """Build :class:`QosParams` from a ``scenario.params`` dict.

        Recognised keys (all optional; absent -> the inert default):

        * ``jitter`` — bool | dict. ``True`` enables jitter at scale 1.0;
          a dict may carry ``{"enabled": bool, "scale": float}``.
        * ``congestion`` — bool | dict. ``True`` enables the queuing model with
          default knobs; a dict may additionally carry the load-source keys
          (``msgs_per_tick``/``edges``/``size_bytes``/``start_s``/``end_s`` —
          consumed by the congestion *emitter*, ignored here) plus any of
          ``rho_cap``/``rho_epsilon``/``drop_threshold``/``drop_span``/
          ``max_drop``/``priority_weighted`` to override the queuing knobs.

        A congestion dict enables the model **iff** it either sets
        ``"enabled": True`` or actually dials load (``msgs_per_tick > 0`` or a
        non-empty ``injected_offered_bytes``) — so a bare ``{"msgs_per_tick": 0}``
        (the design's "inert" form) stays off and the baseline is unchanged.
        """
        p = dict(params or {})

        # --- jitter ---
        jitter_enabled = False
        jitter_scale = 1.0
        jraw = p.get("jitter", None)
        if isinstance(jraw, dict):
            jitter_enabled = bool(jraw.get("enabled", True))
            jitter_scale = float(jraw.get("scale", 1.0))
        elif jraw is not None:
            jitter_enabled = bool(jraw)

        # --- congestion ---
        congestion_enabled = False
        kw: Dict = {}
        craw = p.get("congestion", None)
        if isinstance(craw, dict):
            # Explicit enable flag wins; else infer from whether load is dialed.
            if "enabled" in craw:
                congestion_enabled = bool(craw["enabled"])
            else:
                msgs = int(craw.get("msgs_per_tick", 0) or 0)
                inj = craw.get("injected_offered_bytes", None)
                congestion_enabled = bool(msgs > 0 or (isinstance(inj, dict) and len(inj) > 0))
            for key in ("rho_cap", "rho_epsilon", "drop_threshold",
                        "drop_span", "max_drop"):
                if key in craw:
                    kw[key] = float(craw[key])
            if "priority_weighted" in craw:
                kw["priority_weighted"] = bool(craw["priority_weighted"])
        elif craw is not None:
            congestion_enabled = bool(craw)

        return cls(
            jitter_enabled=jitter_enabled,
            jitter_scale=jitter_scale,
            congestion_enabled=congestion_enabled,
            **kw,
        )


# ---------------------------------------------------------------------------
# Jitter (deterministic, one-sided, per hop)
# ---------------------------------------------------------------------------

def hop_jitter_magnitude_ms(link: "Link") -> float:
    """Per-hop jitter magnitude for ``link`` (its ``params["jitter_ms"]``).

    Falls back to a tier default keyed by ``link.params["tier"]`` (if the builder
    tagged one), else ``0.0``. The builder populates ``jitter_ms`` per link
    from :data:`TIER_JITTER_MS`, so on a real topology this returns that value.
    """
    params = getattr(link, "params", None) or {}
    if "jitter_ms" in params:
        try:
            return max(0.0, float(params["jitter_ms"]))
        except (TypeError, ValueError):
            return 0.0
    tier = str(params.get("tier", "")).lower()
    return float(TIER_JITTER_MS.get(tier, 0.0))


def jitter_ms(link: "Link", rng: random.Random, params: QosParams) -> float:
    """One-sided jitter sample for a single hop over ``link``.

    Drawn uniformly from ``[0, magnitude * scale]`` where ``magnitude`` is the
    link's declared jitter (:func:`hop_jitter_magnitude_ms`). One-sided keeps the
    composed ``e2e_ms`` monotone ``>= base`` (recommended in §1.2). Returns
    ``0.0`` when jitter is disabled or the magnitude is zero — and, crucially,
    does **not draw from** ``rng`` in that case, so the jitter substream's draw
    sequence is only ever advanced when jitter is actually enabled.

    Determinism: ``rng`` must be the dedicated ``comms_jitter`` substream, sampled
    in the fixed order the delivery admit pass uses (message admit order, then hop
    order within a message).
    """
    if not params.jitter_enabled:
        return 0.0
    mag = hop_jitter_magnitude_ms(link) * float(params.jitter_scale)
    if mag <= 0.0:
        return 0.0
    return rng.uniform(0.0, mag)


# ---------------------------------------------------------------------------
# Bandwidth / capacity / queue delay
# ---------------------------------------------------------------------------

def link_capacity_bytes(bandwidth_bps: float, step_s: float) -> float:
    """Bytes a link can serialise in one tick of ``step_s`` seconds.

    ``bandwidth_bps * step_s / 8``, clamped to ``>= 1.0`` so utilization ratios
    never divide by zero (matching the ``max(1.0, ...)`` guard the analytic model
    uses for bandwidth).
    """
    cap = float(bandwidth_bps) * float(step_s) / 8.0
    return cap if cap >= 1.0 else 1.0


def serialization_hop_ms(size_bytes: float, bandwidth_bps: float) -> float:
    """Store-and-forward serialization of ``size_bytes`` over one hop, in ms.

    ``size_bits / bandwidth_bps * 1000`` — the same per-hop term the delivery
    provider's :meth:`_serialization_ms` already sums. Returns ``0.0`` for a
    non-positive bandwidth (an untyped/degenerate link).
    """
    bw = float(bandwidth_bps)
    if bw <= 0.0:
        return 0.0
    return (float(max(0.0, size_bytes)) * 8.0 / bw) * 1000.0


def queue_delay_ms(serial_hop_ms: float, rho_seen: float, params: QosParams) -> float:
    """Bounded M/M/1-style queue delay for one hop.

    ``serial_hop_ms * rho / (1 - min(rho, rho_cap))`` with the denominator floored
    at ``rho_epsilon``. At ``rho -> 0`` this is ~0 (no congestion); at
    ``rho = 0.5`` it adds one serialization time; near ``rho -> 1`` it diverges
    toward the ``rho_cap`` bound. Returns ``0.0`` when congestion is disabled or
    the hop has no serialization cost, so with the model off ``e2e_ms`` is
    unchanged.

    ``rho_seen`` is the **priority-weighted** utilization the message sees on this
    hop (from :class:`LinkLoadAccount`), so a high-priority frame's queue delay
    reflects only equal-or-higher-priority load.
    """
    if not params.congestion_enabled:
        return 0.0
    rho = max(0.0, float(rho_seen))
    if rho <= 0.0 or serial_hop_ms <= 0.0:
        return 0.0
    denom = 1.0 - min(rho, float(params.rho_cap))
    if denom < float(params.rho_epsilon):
        denom = float(params.rho_epsilon)
    return float(serial_hop_ms) * rho / denom


def congestion_drop_p(rho_seen: float, params: QosParams) -> float:
    """Per-hop tail-drop probability under saturation.

    ``clamp((rho - drop_threshold) / drop_span, 0, max_drop)``: zero until
    the priority-weighted utilization exceeds ``drop_threshold`` (offered exceeds
    capacity), then ramps to ``max_drop``. Returns ``0.0`` when congestion is
    disabled. Because ``rho_seen`` is priority-weighted, a high-priority frame
    only tail-drops if the *high-priority* load itself saturates the link — so
    protection survives a bulk flood.
    """
    if not params.congestion_enabled:
        return 0.0
    rho = max(0.0, float(rho_seen))
    span = float(params.drop_span)
    if span <= 0.0:
        return float(params.max_drop) if rho > float(params.drop_threshold) else 0.0
    frac = (rho - float(params.drop_threshold)) / span
    if frac <= 0.0:
        return 0.0
    return min(float(params.max_drop), frac)


# ---------------------------------------------------------------------------
# Per-tick per-link load accounting (the first admit sweep)
# ---------------------------------------------------------------------------

@dataclass
class LinkLoadAccount:
    """Accumulates per-link offered load for one tick, priority-bucketed.

    Built by the delivery provider's **pre-admit accounting sweep** over the
    tick's admitted messages: for each message, for each link on its routed
    path, ``add(link_key, size_bytes, priority)``. A second sweep then computes
    each message's priority-weighted utilization on each hop against the totals.

    Two sweeps (not one) because a message's queue delay depends on *all* traffic
    sharing its links this tick; a single interleaved sweep would make delay
    order-dependent and non-physical.

    Attributes
    ----------
    step_s:
        Tick length (s), used to convert ``bandwidth_bps`` -> capacity bytes.
    capacity:
        Per-link capacity in bytes for this tick (``link_key -> bytes``).
    _by_prio:
        ``link_key -> {priority -> offered_bytes}`` — offered bytes bucketed by
        message priority, so a priority-weighted lookup can sum only the buckets
        at ``>=`` a given priority.
    priority_weighted:
        Mirrors :attr:`QosParams.priority_weighted`; when ``False``,
        :meth:`rho_seen` ignores the priority filter (full shared load).
    """

    step_s: float
    priority_weighted: bool = True
    capacity: Dict[str, float] = field(default_factory=dict)
    _by_prio: Dict[str, Dict[int, float]] = field(default_factory=dict)

    def set_capacity(self, link_key: str, bandwidth_bps: float) -> None:
        """Record a link's per-tick capacity (idempotent per link)."""
        if link_key not in self.capacity:
            self.capacity[link_key] = link_capacity_bytes(bandwidth_bps, self.step_s)

    def add(self, link_key: str, size_bytes: float, priority: int,
            bandwidth_bps: float) -> None:
        """Add ``size_bytes`` of priority-``priority`` load onto ``link_key``.

        Also records the link's capacity from ``bandwidth_bps`` on first sight so
        the caller does not need a separate capacity pass.
        """
        self.set_capacity(link_key, bandwidth_bps)
        bucket = self._by_prio.setdefault(link_key, {})
        bucket[priority] = bucket.get(priority, 0.0) + float(max(0.0, size_bytes))

    def offered_bytes(self, link_key: str, min_priority: Optional[int] = None) -> float:
        """Total offered bytes on ``link_key``.

        With ``min_priority`` set (and priority-weighting on), sum only the
        buckets whose priority is ``>= min_priority`` (equal-or-higher priority) —
        the strict-priority-queuing view. With it ``None`` (or weighting off),
        sum all buckets (full shared load).
        """
        bucket = self._by_prio.get(link_key)
        if not bucket:
            return 0.0
        if min_priority is None or not self.priority_weighted:
            return float(sum(bucket.values()))
        return float(sum(b for p, b in bucket.items() if p >= min_priority))

    def total_bytes(self, link_key: str) -> float:
        """Total offered bytes on ``link_key`` across all priorities."""
        return self.offered_bytes(link_key, None)

    def rho_seen(self, link_key: str, priority: int) -> float:
        """Priority-weighted utilization a priority-``priority`` msg sees on a hop.

        ``load(prio >= priority) / capacity``. This is the value fed to
        :func:`queue_delay_ms` and :func:`congestion_drop_p`, so a GOOSE (100)
        frame's utilization reflects ~only GOOSE load even under a DNP3 (40)
        flood, while the DNP3 frame sees the full load and queues.
        """
        cap = self.capacity.get(link_key)
        if cap is None or cap <= 0.0:
            return 0.0
        return self.offered_bytes(link_key, priority) / cap

    def rho_total(self, link_key: str) -> float:
        """Unweighted utilization (all priorities) — used for ``max_link_rho``."""
        cap = self.capacity.get(link_key)
        if cap is None or cap <= 0.0:
            return 0.0
        return self.total_bytes(link_key) / cap

    def max_rho(self) -> float:
        """Peak unweighted utilization over all links seen this tick (0 if none)."""
        best = 0.0
        for lk in self.capacity:
            r = self.rho_total(lk)
            if r > best:
                best = r
        return best


def path_link_keys(path: Iterable[str]) -> Tuple[Tuple[str, str], ...]:
    """Consecutive ``(u, v)`` hop pairs of a node-id ``path``."""
    nodes = list(path)
    return tuple((nodes[i], nodes[i + 1]) for i in range(len(nodes) - 1))


__all__ = [
    "TIER_JITTER_MS",
    "QosParams",
    "LinkLoadAccount",
    "hop_jitter_magnitude_ms",
    "jitter_ms",
    "link_capacity_bytes",
    "serialization_hop_ms",
    "queue_delay_ms",
    "congestion_drop_p",
    "path_link_keys",
]
