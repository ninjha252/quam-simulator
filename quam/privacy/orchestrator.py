"""QAN event orchestration: real anonymous notify + cover traffic.

Ported (cleaned) from v1 ``quam_microgrid/quam/threat.py`` ``QANConfig`` (lines
971-986) and ``QANOrchestrator`` (lines 1029-1175).

Deviation from v1 (documented): the v1
orchestrator ran inside a ``simpy.Environment`` and ``yield``-ed timeouts. Because
the entire emission timeline is a pure function of the event time, window, mixing
delay and the RNG draws, this port drops simpy and instead computes each message's
``created_ms`` arithmetically, then emits in time order. Behavior is preserved:

  * a synchronized per-candidate cover burst centered on ``t_event_s`` (with
    ``+/- sync_burst_jitter_ms``);
  * ``cover_rate_per_s`` cover messages spread uniformly over ``2*window_s + 1``
    seconds, each with an extra uniform mixing delay;
  * the single real ``QAN_NOTIFY`` centered on ``t_event_s`` (plus mixing delay);
  * an indistinguishable wire profile (size/deadline/priority) so real and cover
    look identical to a passive observer when ``indistinguishable_meta`` is set;
  * optional key-cost flags (``auth_*``) carried onto the emitted messages.

Each emitted *anonymized* message is also reported to an optional
:class:`~quam.privacy.inference.TrafficAnalyzer` via ``observe_message`` with its
physical link ``(src, dst)`` stamped, so node/edge taps are exercised.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from quam.comms.messages import Message, MsgType
from .cover import CoverTrafficTracker
from .inference import QANEventSpec, TrafficAnalyzer


EmitFn = Callable[[Message], None]
MsgIdFn = Callable[[], int]


@dataclass
class QANConfig:
    """Cover-traffic / anonymization parameters for the orchestrator."""

    cover_rate_per_s: float = 3.0
    window_s: int = 5
    mixing_delay_ms: int = 40
    sync_burst_per_candidate: bool = True
    sync_burst_jitter_ms: int = 10
    indistinguishable_meta: bool = True
    qan_size_bytes: int = 220
    cover_size_bytes: int = 180
    qan_deadline_ms: int = 250
    cover_deadline_ms: int = 400
    # Optional key-cost model: allow QAN/cover traffic to consume auth keys.
    auth_real_notify: bool = False
    auth_cover: bool = False
    auth_sync_burst: bool = False


# Internal scheduled-emission record: (created_ms, msg, kind) where kind is
# "cover" or "real_qan" for the cost tracker.
_Scheduled = Tuple[int, Message, str]


class QANOrchestrator:
    """Emit one QAN event's worth of cover + real anonymous traffic.

    simpy-free port: ``schedule_event`` synchronously builds and emits the full
    message set for the event (covers, per-candidate sync burst, real notify),
    optionally feeding a :class:`TrafficAnalyzer` and a :class:`CoverTrafficTracker`.
    """

    def __init__(
        self,
        rng: random.Random,
        cfg: QANConfig,
        msg_id_fn: MsgIdFn,
        emit_fn: EmitFn,
        cover_tracker: Optional[CoverTrafficTracker] = None,
        analyzer: Optional[TrafficAnalyzer] = None,
    ):
        self.rng = rng
        self.cfg = cfg
        self.msg_id_fn = msg_id_fn
        self.emit_fn = emit_fn
        self.cover_tracker = cover_tracker
        self.analyzer = analyzer

    # -- wire profile --------------------------------------------------------

    def _wire_profile(self, *, is_real: bool) -> Tuple[int, int, int]:
        """(size_bytes, deadline_ms, priority) for a real/cover notification."""
        # When enabled, both real/cover notifications look identical on wire.
        if self.cfg.indistinguishable_meta:
            return (int(self.cfg.qan_size_bytes), int(self.cfg.qan_deadline_ms), 1)
        if is_real:
            return (int(self.cfg.qan_size_bytes), int(self.cfg.qan_deadline_ms), 1)
        return (int(self.cfg.cover_size_bytes), int(self.cfg.cover_deadline_ms), 0)

    # -- public API ----------------------------------------------------------

    def _make_spec(
        self,
        *,
        true_sender: str,
        candidates: List[str],
        receiver: str,
        t_event_s: int,
    ) -> QANEventSpec:
        """Build the :class:`QANEventSpec` for one event (no emission).

        The candidate set excludes the receiver and always includes the true
        sender, matching v1.
        """
        sender_candidates = [c for c in candidates if c != receiver]
        if true_sender not in sender_candidates:
            sender_candidates.append(true_sender)
        if not sender_candidates:
            sender_candidates = [true_sender]

        return QANEventSpec(
            sender_candidates=list(sender_candidates),
            receiver=receiver,
            t_event_s=int(t_event_s),
            window_s=int(self.cfg.window_s),
            mixing_delay_ms=int(self.cfg.mixing_delay_ms),
            cover_rate_per_s=float(self.cfg.cover_rate_per_s),
        )

    def build_event(
        self,
        *,
        true_sender: str,
        candidates: List[str],
        receiver: str,
        t_event_s: int,
    ) -> Tuple[QANEventSpec, List[_Scheduled]]:
        """Construct one event's full message mix **without** emitting/observing.

        Additive refactor. Returns the event's
        :class:`QANEventSpec` together with the time-sorted
        ``[(created_ms, msg, kind)]`` schedule (per-candidate sync burst, covers
        spread over the window, and the single real notify). RNG draws happen here
        in the same order :meth:`schedule_event` used, so the library ``_selftest``
        (which calls :meth:`schedule_event`) is byte-for-byte unchanged: it simply
        builds then emits. A ``Provider`` can instead spread the returned schedule
        across ticks (emitting each message at ~its ``created_ms``) so cover traffic
        realistically rides — and suffers — per-tick congestion/loss over the
        ``quam.net`` delivery topology.
        """
        spec = self._make_spec(
            true_sender=true_sender,
            candidates=candidates,
            receiver=receiver,
            t_event_s=t_event_s,
        )
        scheduled: List[_Scheduled] = []
        # RNG draw order mirrors v1's concurrent simpy processes started in this
        # sequence: sync burst, then covers, then real notify.
        if self.cfg.sync_burst_per_candidate:
            scheduled.extend(self._build_sync_burst(spec))
        scheduled.extend(self._build_covers(spec))
        scheduled.append(self._build_real_notify(true_sender=true_sender, spec=spec))
        # Emit in time order so a passive observer / network sees a monotone stream.
        scheduled.sort(key=lambda item: item[0])
        return spec, scheduled

    def schedule_event(
        self,
        *,
        true_sender: str,
        candidates: List[str],
        receiver: str,
        t_event_s: int,
    ) -> QANEventSpec:
        """Emit the full traffic mix for one event; return its :class:`QANEventSpec`.

        The candidate set excludes the receiver and always includes the true
        sender, matching v1. Now a thin wrapper over :meth:`build_event` +
        synchronous :meth:`_emit` (behavior preserved for the library ``_selftest``).
        """
        spec, scheduled = self.build_event(
            true_sender=true_sender,
            candidates=candidates,
            receiver=receiver,
            t_event_s=t_event_s,
        )
        for created_ms, msg, kind in scheduled:
            self._emit(msg, created_ms=created_ms, kind=kind)
        return spec

    def _build_sync_burst(self, spec: QANEventSpec) -> List[_Scheduled]:
        """One cover from every candidate, clustered at ``t_event_s`` with jitter."""
        out: List[_Scheduled] = []
        base_ms = spec.t_event_s * 1000
        for sender in spec.sender_candidates:
            jitter_ms = self.rng.uniform(
                -float(self.cfg.sync_burst_jitter_ms),
                float(self.cfg.sync_burst_jitter_ms),
            )
            created_ms = int(base_ms + jitter_ms)
            size, deadline, priority = self._wire_profile(is_real=False)
            msg = Message(
                msg_id=self.msg_id_fn(),
                created_ms=created_ms,
                src=sender,
                dst=spec.receiver,
                msg_type=MsgType.COVER,
                priority=priority,
                deadline_ms=deadline,
                size_bytes=size,
                requires_auth=bool(self.cfg.auth_sync_burst),
                requires_anon=True,
                is_attack=False,
                payload={"qan_event_t_s": spec.t_event_s, "sync_burst": True},
            )
            out.append((created_ms, msg, "cover"))
        return out

    def _build_covers(self, spec: QANEventSpec) -> List[_Scheduled]:
        """``cover_rate_per_s`` covers spread over the window, with mixing delay."""
        out: List[_Scheduled] = []
        total_duration_s = 2 * spec.window_s + 1
        n_cover = int(max(0.0, round(spec.cover_rate_per_s * total_duration_s)))

        start_ms = (spec.t_event_s - spec.window_s) * 1000
        offsets = sorted(self.rng.uniform(0.0, float(total_duration_s)) for _ in range(n_cover))
        for off in offsets:
            src = self.rng.choice(spec.sender_candidates)
            mix_s = self.rng.uniform(0.0, spec.mixing_delay_ms / 1000.0)
            created_ms = int(start_ms + off * 1000 + mix_s * 1000)
            size, deadline, priority = self._wire_profile(is_real=False)
            msg = Message(
                msg_id=self.msg_id_fn(),
                created_ms=created_ms,
                src=src,
                dst=spec.receiver,
                msg_type=MsgType.COVER,
                priority=priority,
                deadline_ms=deadline,
                size_bytes=size,
                requires_auth=bool(self.cfg.auth_cover),
                requires_anon=True,
                is_attack=False,
                payload={"qan_event_t_s": spec.t_event_s},
            )
            out.append((created_ms, msg, "cover"))
        return out

    def _build_real_notify(self, *, true_sender: str, spec: QANEventSpec) -> _Scheduled:
        """The single real ``QAN_NOTIFY``, centered on the event with mixing delay."""
        base_ms = spec.t_event_s * 1000
        mix_s = self.rng.uniform(0.0, spec.mixing_delay_ms / 1000.0)
        created_ms = int(base_ms + mix_s * 1000)
        size, deadline, priority = self._wire_profile(is_real=True)
        qan = Message(
            msg_id=self.msg_id_fn(),
            created_ms=created_ms,
            src=true_sender,
            dst=spec.receiver,
            msg_type=MsgType.QAN_NOTIFY,
            priority=priority,
            deadline_ms=deadline,
            size_bytes=size,
            requires_auth=bool(self.cfg.auth_real_notify),
            requires_anon=True,
            is_attack=False,
            payload={"qan_event_t_s": spec.t_event_s, "qan_true_sender": true_sender},
        )
        return (created_ms, qan, "real_qan")

    def _emit(self, msg: Message, *, created_ms: int, kind: str) -> None:
        self.emit_fn(msg)
        if self.analyzer is not None:
            # Stamp the physical link so node/edge taps can filter on it.
            self.analyzer.observe_message(msg, link_u=msg.src, link_v=msg.dst)
        if self.cover_tracker is not None:
            t_s = created_ms // 1000
            if kind == "real_qan":
                self.cover_tracker.record_real_qan(t_s, msg)
            else:
                self.cover_tracker.record_cover(t_s, msg)


__all__ = ["QANConfig", "QANOrchestrator", "EmitFn", "MsgIdFn"]
