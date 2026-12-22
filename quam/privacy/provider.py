"""Provider seam for QAN privacy on the *realistic* comms model.

``quam.privacy`` was first a standalone library: the
:class:`~quam.privacy.orchestrator.QANOrchestrator` built the cover + real
notification mix and **directly** fed the attacker at emission, on the *logical*
``(src, dst)`` link — never routed, never delivered, never lost (the "abstract
comms" validation). The
``Provider`` wrapper belongs here, "where real ``(src, dst) -> link`` routing lives".

This module is that wrapper. It composes the **unchanged** ported inference math
(``QANOrchestrator`` / ``TrafficAnalyzer`` / ``CoverTrafficTracker`` /
``DeanonReport``) and only redirects *emission* and *observation* through the
delivery seam:

* :class:`PrivacyProvider` (``name = "privacy"``, runs **before** the comms
  provider) schedules QAN events and emits their cover + real ``QAN_NOTIFY``
  traffic onto ``world.extra[MESSAGES]`` — the same bus threat + protocols use —
  so :class:`~quam.comms.delivery.LayeredCommsProvider` **delivers** it over the
  ``quam.net`` topology (routed, latency + jitter + congestion + loss). It does
  **not** self-feed the analyzer (``analyzer=None``): observation happens at
  delivery. Candidates/receiver are real topology endpoints (``mgcc.mg{i}`` via
  :func:`~quam.core.loop_keys.mgcc_node`). Each event's
  messages are spread across ticks by their ``created_ms`` (not dumped in one
  tick), so cover traffic realistically rides — and suffers — per-tick
  congestion. End-of-run it arms the shared analyzer per event and
  runs :meth:`TrafficAnalyzer.infer_sender`, publishing ``PRIVACY_EVENTS`` and a
  ``DeanonReport``-derived ``PRIVACY_STATS``.

* :class:`PrivacyObserverProvider` (``name = "privacy_observer"``, runs **after**
  the comms provider) scans ``world.extra[DELIVERED_MESSAGES]`` for anonymized
  traffic and, for each delivered anon message, emits **one**
  :class:`~quam.privacy.observation.Observation` **per traversed hop** in
  ``payload["net_path"]`` that matches the attacker's scope filter (global /
  node_tap / edge_tap), stamping ``link_u, link_v`` of the matching hop — so taps
  operate on the **real routed links**, closing the caveat
  where taps saw only the logical ``(src, dst)``. If ``net_path`` is absent
  (the comms payload key is missing) it falls back to the logical ``(src, dst)``
  so this provider is never blocked on comms.

Because a message dropped by comms (loss / congestion) never lands in
``DELIVERED_MESSAGES``, the attacker simply never sees it — anonymity can only
*improve* under loss, and the capability ordering becomes a statement about the
*delivered* mix (and the new "loss doesn't help the attacker" claim).

Determinism: QAN volume/timing is drawn from a dedicated substream
``derive_rng(seed, "privacy_qan")`` (independent of every comms substream). The
observer is deterministic given delivery (itself deterministic per seed). Same
seed -> identical ``PRIVACY_STATS`` / ``PRIVACY_EVENTS``.

Anti-scope-creep: this module touches **only** the provider seam + the additive
``QANOrchestrator.build_event`` refactor. It does not modify ``inference.py`` /
``observation.py`` / ``cover.py`` / ``metrics.py`` math.
"""
from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core.interfaces import Provider, WorldState
from ..core.loop_keys import (
    DELIVERED_MESSAGES,
    MESSAGES,
    PRIVACY_EVENTS,
    PRIVACY_STATS,
    mgcc_node,
)
from ..core.rng import derive_rng
from ..comms.messages import Message
from .cover import CoverTrafficTracker
from .inference import QANEventSpec, TrafficAnalyzer
from .metrics import DeanonReport
from .observation import AttackerObservationConfig, ObservationScope
from .orchestrator import QANConfig, QANOrchestrator


# Internal scheduled-emission record (mirrors orchestrator._Scheduled):
# (created_ms, msg, kind) where kind is "cover" or "real_qan".
_Scheduled = Tuple[int, Message, str]


def _as_scope(value: Any) -> ObservationScope:
    """Coerce a scope name / enum into an :class:`ObservationScope`."""
    if isinstance(value, ObservationScope):
        return value
    try:
        return ObservationScope(str(value))
    except ValueError:
        return ObservationScope.GLOBAL


def _resolve_endpoint(ep: Any) -> str:
    """Map a scenario-supplied endpoint to a real topology node id.

    ``mg{i}`` -> its MGCC (``mgcc.mg{i}``), consistent with
    ``LayeredCommsProvider._resolve_endpoint``. Anything already dotted (an actual
    device id such as ``mgcc.mg1``) passes through unchanged.
    """
    s = str(ep)
    if s.startswith("mg") and s[2:].isdigit():
        return mgcc_node(s)
    return s


def _resolve_tap_edge(edge: Any) -> Optional[Tuple[str, str]]:
    if edge is None:
        return None
    a, b = edge
    return (_resolve_endpoint(a), _resolve_endpoint(b))


class PrivacyProvider(Provider):
    """Emit QAN cover + real traffic onto the bus; run end-of-run deanonymization.

    Composes the ported ``QANOrchestrator`` (with ``analyzer=None`` so it does not
    self-feed the attacker) and the shared ``TrafficAnalyzer`` /
    ``CoverTrafficTracker``. Runs **before** the comms provider so its bus
    emissions are admitted the same tick.
    """

    name = "privacy"

    def __init__(self) -> None:
        self.rng: random.Random = random.Random()
        self.cfg = QANConfig()

        # Real topology endpoints (device-id space).
        self.candidates: List[str] = []
        self.receiver: str = ""

        # Attacker observability (shared with the observer provider).
        self.scope: ObservationScope = ObservationScope.GLOBAL
        self.tap_node: Optional[str] = None
        self.tap_edge: Optional[Tuple[str, str]] = None

        # Composed, unchanged ported components.
        self.analyzer: Optional[TrafficAnalyzer] = None
        self.tracker: CoverTrafficTracker = CoverTrafficTracker()
        self.orch: Optional[QANOrchestrator] = None

        # Event schedule + pending per-tick emission queue.
        # events: list of (spec, true_sender) armed post-hoc for inference.
        self.events: List[Tuple[QANEventSpec, str]] = []
        # pending: time-sorted (created_ms, msg, kind) not yet placed on the bus.
        self._pending: List[_Scheduled] = []
        self._pending_idx: int = 0

        # Running anon delivery accounting (filled by the observer via shared refs).
        self.emitted_anon: int = 0

        # Monotonic message-id source for QAN traffic.
        self._msg_counter: int = 0

        # Set each step so the emit closure / teardown can reach the blackboard.
        self._world: Optional[WorldState] = None
        self._inferred: bool = False

    # ------------------------------------------------------------------
    def _next_msg_id(self) -> int:
        self._msg_counter += 1
        # Offset into a high band so QAN ids never collide with protocol/threat ids.
        return 900_000_000 + self._msg_counter

    def _emit_to_bus(self, msg: Message) -> None:
        """emit_fn for the orchestrator: append onto *this tick's* message bus."""
        world = self._world
        if world is None:
            return
        bus = world.extra.setdefault(MESSAGES, [])
        bus.append(msg)

    # ------------------------------------------------------------------
    def setup(self, scenario, rng: random.Random) -> None:
        params = dict(getattr(scenario, "params", {}) or {})
        qan_params = dict(params.get("qan", {}) or {})
        seed = int(getattr(scenario, "seed", 0))

        # Dedicated QAN substream, independent of every comms substream.
        # ``rng`` (the orchestrator-derived "privacy" stream) is ignored in
        # favour of this named stream so the number is stable regardless of the
        # provider's position/name in the chain.
        self.rng = derive_rng(seed, "privacy_qan")

        # -- QAN config --------------------------------------------------------
        self.cfg = QANConfig(
            cover_rate_per_s=float(qan_params.get("cover_rate_per_s", 4.0)),
            window_s=int(qan_params.get("window_s", 5)),
            mixing_delay_ms=int(qan_params.get("mixing_delay_ms", 40)),
            sync_burst_per_candidate=bool(qan_params.get("sync_burst_per_candidate", True)),
            sync_burst_jitter_ms=int(qan_params.get("sync_burst_jitter_ms", 10)),
            indistinguishable_meta=bool(qan_params.get("indistinguishable_meta", True)),
            qan_size_bytes=int(qan_params.get("qan_size_bytes", 220)),
            cover_size_bytes=int(qan_params.get("cover_size_bytes", 180)),
            qan_deadline_ms=int(qan_params.get("qan_deadline_ms", 250)),
            cover_deadline_ms=int(qan_params.get("cover_deadline_ms", 400)),
            auth_real_notify=bool(qan_params.get("auth_real_notify", False)),
            auth_cover=bool(qan_params.get("auth_cover", False)),
            auth_sync_burst=bool(qan_params.get("auth_sync_burst", False)),
        )

        # -- candidates / receiver as REAL topology endpoints ------------------
        n_mgs = int(getattr(scenario, "n_microgrids", 3))
        raw_candidates = qan_params.get("candidates")
        raw_receiver = qan_params.get("receiver")
        # Default: receiver = mgcc.mg0 (the coordination hub in a centralized
        # star, where every candidate has a direct one-hop link), candidates =
        # every *other* microgrid's MGCC. This mirrors the library ladder over the
        # real routed topology (tap a *candidate*, not the
        # receiver).
        if raw_receiver is None:
            self.receiver = mgcc_node("mg0")
        else:
            self.receiver = _resolve_endpoint(raw_receiver)
        if raw_candidates is None:
            cand = [mgcc_node(f"mg{i}") for i in range(n_mgs)]
        else:
            cand = [_resolve_endpoint(c) for c in raw_candidates]
        # Candidate senders exclude the receiver.
        self.candidates = [c for c in cand if c != self.receiver]
        if not self.candidates:
            # Degenerate 1-microgrid config: keep the receiver as sole candidate
            # so the machinery still runs (chance = 1.0).
            self.candidates = list(cand)

        # -- attacker scope ----------------------------------------------------
        self.scope = _as_scope(qan_params.get("scope", "global"))
        tap_node = qan_params.get("tap_node")
        tap_edge = qan_params.get("tap_edge")
        self.tap_node = _resolve_endpoint(tap_node) if tap_node is not None else None
        self.tap_edge = _resolve_tap_edge(tap_edge)

        obs_cfg = AttackerObservationConfig(
            scope=self.scope, tap_node=self.tap_node, tap_edge=self.tap_edge,
        )
        # Shared analyzer: emission (here, analyzer=None) does NOT feed it; the
        # observer provider does, at delivery, on the routed links.
        self.analyzer = TrafficAnalyzer(
            sender_candidates=list(self.candidates), observation_cfg=obs_cfg,
        )
        self.tracker = CoverTrafficTracker()
        self.orch = QANOrchestrator(
            rng=self.rng,
            cfg=self.cfg,
            msg_id_fn=self._next_msg_id,
            emit_fn=self._emit_to_bus,     # onto the bus -> delivered by comms
            cover_tracker=self.tracker,    # emission-time cost accounting (kept)
            analyzer=None,                 # <- critical: no self-feed at emission
        )

        # -- event schedule (deterministic from the QAN substream) -------------
        self.events = []
        self._pending = []
        self._pending_idx = 0
        self.emitted_anon = 0
        self._msg_counter = 0
        self._inferred = False
        self._world = None

        events_spec = self._build_event_schedule(qan_params, scenario)
        merged: List[_Scheduled] = []
        for true_sender, t_event_s in events_spec:
            spec, scheduled = self.orch.build_event(
                true_sender=true_sender,
                candidates=list(self.candidates),
                receiver=self.receiver,
                t_event_s=int(t_event_s),
            )
            self.events.append((spec, true_sender))
            merged.extend(scheduled)
        # Emit in global time order across ticks.
        merged.sort(key=lambda item: item[0])
        self._pending = merged

    def _build_event_schedule(
        self, qan_params: Dict[str, Any], scenario,
    ) -> List[Tuple[str, int]]:
        """Deterministic ``[(true_sender, t_event_s)]`` schedule for the run.

        An explicit ``qan["events"] = [[sender, t_s], ...]`` overrides. Otherwise
        ``n_events`` events are spaced across the horizon (leaving a
        ``window_s``-sized margin at each end so every window fits), with the true
        sender rotating deterministically through the candidate pool so accuracy is
        not an artifact of one fixed answer.
        """
        explicit = qan_params.get("events")
        if explicit:
            out: List[Tuple[str, int]] = []
            for ev in explicit:
                sender, t_s = ev[0], ev[1]
                out.append((_resolve_endpoint(sender), int(t_s)))
            return out

        n_events = int(qan_params.get("qan_events", qan_params.get("n_events", 8)))
        n_events = max(1, n_events)
        horizon_s = float(getattr(scenario, "horizon_s", 600.0))
        w = int(self.cfg.window_s)
        # Usable span leaving a margin at each end so every event window fits and
        # its trailing-edge covers (at ``t_event + window``) still *deliver* before
        # the final tick: a leading margin of ``window`` and a trailing margin of
        # ``2*window + 1`` (window for the trailing edge + slack for e2e delivery
        # latency, which does not shift ``created_ms`` but does shift delivery).
        lo = w + 1
        hi = max(lo + 1, int(horizon_s) - (2 * w) - 2)
        span = hi - lo
        out = []
        if n_events == 1:
            times = [lo + span // 2]
        else:
            step = span / float(n_events)
            times = [int(lo + step * (k + 0.5)) for k in range(n_events)]
        cand = list(self.candidates)
        for k, t_s in enumerate(times):
            true_sender = cand[k % len(cand)]
            out.append((true_sender, int(t_s)))
        return out

    # ------------------------------------------------------------------
    def step(self, world: WorldState) -> None:
        self._world = world
        if self.orch is None:
            return
        t_s = int(math.floor(world.clock.t_s + 1e-9))

        # Move every pending message whose intended emission tick has arrived onto
        # *this* tick's bus (emit-by-created_ms across ticks). The
        # queue is time-sorted, so a single forward scan suffices; anything whose
        # created tick is <= now is flushed (covers a horizon that starts after an
        # event's leading window edge — nothing is silently lost).
        n = len(self._pending)
        while self._pending_idx < n:
            created_ms, msg, kind = self._pending[self._pending_idx]
            if (created_ms // 1000) > t_s:
                break
            self._emit(msg, created_ms=created_ms, kind=kind)
            self._pending_idx += 1

    def _emit(self, msg: Message, *, created_ms: int, kind: str) -> None:
        self._emit_to_bus(msg)
        if bool(getattr(msg, "requires_anon", False)):
            self.emitted_anon += 1
        # Emission-time cost accounting (mirrors the orchestrator's own path).
        t_s = created_ms // 1000
        if kind == "real_qan":
            self.tracker.record_real_qan(t_s, msg)
        else:
            self.tracker.record_cover(t_s, msg)

    # ------------------------------------------------------------------
    def teardown(self) -> None:
        """End-of-run inference -> PRIVACY_EVENTS / PRIVACY_STATS."""
        self._finalize()

    def _finalize(self) -> None:
        if self._inferred:
            return
        self._inferred = True
        world = self._world
        analyzer = self.analyzer
        if world is None or analyzer is None:
            return

        report = DeanonReport()
        events_out: List[Dict[str, Any]] = []
        for i, (spec, true_sender) in enumerate(self.events):
            # Arm the shared analyzer (keeps accumulated observations) and infer
            # over the delivered, routed, scope-filtered evidence the observer fed.
            analyzer.arm_event(spec)
            result = analyzer.infer_sender()
            report.record_inference(
                event_id=f"{self.scope.value}_ev{i}",
                t_event_s=spec.t_event_s,
                receiver=spec.receiver,
                true_sender=true_sender,
                result=result,
            )
            events_out.append({
                "event_id": f"{self.scope.value}_ev{i}",
                "t_event_s": spec.t_event_s,
                "receiver": spec.receiver,
                "true_sender": true_sender,
                "candidates": list(spec.sender_candidates),
                "inferred_sender": result["top1"],
                "top1_candidate": result.get("top1_candidate", result.get("top1", "")),
                "top1_prob": float(result["top1_prob"]),
                "correct": bool(true_sender == result["top1"]),
                "abstained": bool(result.get("abstained", False)),
                "n_obs_window": int(result.get("n_obs_window", 0)),
                "entropy_bits": float(result["entropy_bits"]),
            })

        world.extra[PRIVACY_EVENTS] = events_out
        world.extra[PRIVACY_STATS] = self._build_stats(report)

    def _build_stats(self, report: DeanonReport) -> Dict[str, Any]:
        m = report.summarize_privacy()
        cov = self.tracker.get_summary()
        n_candidates = max(1, len(self.candidates))
        delivered_anon = int(getattr(self, "delivered_anon", 0))
        dropped_anon = max(0, int(self.emitted_anon) - delivered_anon)
        return {
            "scope": self.scope.value,
            "n_events": int(m["n_events"]),
            "top1_acc": float(m["deanon_top1_acc"]),
            "non_abstain_acc": float(m["deanon_top1_acc_non_abstain"]),
            "abstain_rate": float(m["deanon_abstain_rate"]),
            "brier": float(m["deanon_brier_top1"]),
            "ece": float(m["deanon_ece_top1"]),
            "mean_entropy_bits": float(m["deanon_entropy_mean_bits"]),
            "chance": 1.0 / n_candidates,
            "cover_overhead_ratio": float(cov["cover_overhead_ratio"]),
            "cover_msgs_per_event": float(cov["cover_messages_per_real_event"]),
            "emitted_anon": int(self.emitted_anon),
            "delivered_anon": delivered_anon,
            "dropped_anon": dropped_anon,
        }

    # ------------------------------------------------------------------
    @property
    def delivered_anon(self) -> int:
        """Total anon messages the observer has seen delivered (0 until wired)."""
        return getattr(self, "_delivered_anon", 0)

    @delivered_anon.setter
    def delivered_anon(self, value: int) -> None:
        self._delivered_anon = int(value)


# ---------------------------------------------------------------------------
# Observer — feed the shared analyzer from DELIVERED, routed anon traffic.
# ---------------------------------------------------------------------------

class PrivacyObserverProvider(Provider):
    """Observe delivered anonymized traffic on its **routed** links, under scope.

    Runs **after** the comms provider (so ``DELIVERED_MESSAGES`` is populated).
    Shares the :class:`PrivacyProvider`'s :class:`TrafficAnalyzer`: for each
    delivered ``requires_anon`` message it emits one
    :class:`~quam.privacy.observation.Observation` per traversed hop in
    ``payload["net_path"]`` that matches the attacker's scope filter, stamping the
    matching hop's ``(u, v)``. Falls back to the logical ``(src, dst)`` if the
    routed path is not recorded.
    """

    name = "privacy_observer"

    def __init__(self, emitter: Optional[PrivacyProvider] = None) -> None:
        # Bound to the emitter so both share one analyzer / accounting.
        self.emitter = emitter
        self._seen_ids: set = set()
        self._delivered_anon: int = 0

    def bind(self, emitter: PrivacyProvider) -> None:
        self.emitter = emitter

    def setup(self, scenario, rng: random.Random) -> None:
        self._seen_ids = set()
        self._delivered_anon = 0

    # ------------------------------------------------------------------
    def step(self, world: WorldState) -> None:
        emitter = self.emitter
        if emitter is None or emitter.analyzer is None:
            return
        analyzer = emitter.analyzer
        obs_cfg = analyzer.observation_cfg

        delivered = world.extra.get(DELIVERED_MESSAGES, []) or []
        for msg in delivered:
            if not bool(getattr(msg, "requires_anon", False)):
                continue
            # Guard against double-counting if a delivered set were ever re-scanned.
            mid = getattr(msg, "msg_id", None)
            if mid is not None:
                if mid in self._seen_ids:
                    continue
                self._seen_ids.add(mid)
            self._delivered_anon += 1

            hops = self._routed_hops(msg)
            recorded = False
            for (u, v) in hops:
                if _hop_observable(obs_cfg, u, v):
                    analyzer.observe_message(msg, link_u=u, link_v=v)
                    recorded = True
            # Global scope always observes (its filter ignores the link); if for
            # some reason no hop matched but the attacker is global, record once on
            # the logical link so the globally-visible message is not dropped.
            if not recorded and obs_cfg.scope == ObservationScope.GLOBAL:
                analyzer.observe_message(msg, link_u=str(msg.src), link_v=str(msg.dst))

        # Surface the running delivered-anon count back onto the shared emitter so
        # PRIVACY_STATS can report delivered/dropped anon.
        emitter.delivered_anon = self._delivered_anon

    def _routed_hops(self, msg: Message) -> List[Tuple[str, str]]:
        """Hop list ``[(u, v), ...]`` from the recorded routed path.

        Uses ``payload["net_path"]`` (the routed node list comms stamps in
        ``_admit``). Falls back to the single logical hop ``(src, dst)`` if absent,
        so this provider is never blocked on comms.
        """
        path = None
        payload = getattr(msg, "payload", None)
        if isinstance(payload, dict):
            path = payload.get("net_path")
        if isinstance(path, (list, tuple)) and len(path) >= 2:
            return [(str(path[i]), str(path[i + 1])) for i in range(len(path) - 1)]
        return [(str(msg.src), str(msg.dst))]

    def teardown(self) -> None:
        emitter = self.emitter
        if emitter is not None:
            emitter.delivered_anon = self._delivered_anon


def _hop_observable(obs_cfg: AttackerObservationConfig, u: str, v: str) -> bool:
    """Would an attacker with ``obs_cfg`` observe a message on link ``(u, v)``?

    Reuses the ported ``AttackerObservationConfig.is_observable`` filter (unchanged
    math) by constructing a minimal probe :class:`Observation` on the hop. GLOBAL
    ignores the link; NODE_TAP requires the hop to touch ``tap_node``; EDGE_TAP
    requires the hop to be exactly ``tap_edge`` (order-independent).
    """
    from .observation import Observation
    probe = Observation(
        t_ms=0, src=u, dst=v, msg_type="anon_meta", size_bytes=0,
        requires_anon=True, obs_channel="anon", link_u=str(u), link_v=str(v),
    )
    return obs_cfg.is_observable(probe)


__all__ = ["PrivacyProvider", "PrivacyObserverProvider"]
