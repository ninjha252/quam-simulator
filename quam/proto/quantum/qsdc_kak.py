"""QSDC/KAK — the ``Protocol`` wiring layer for keyless PRIORITY_ACTION transmission.

Wires the pure KAK three-stage math (``quam.quantum.primitives.kak_math``) into
QuAM's real message flow (all
four design corrections applied):

* **Per-tick decision input**: a single scalar, ``world.quantum.link_qber[link]``
  (the REAL emergent per-tick QBER the substrate publishes — v1's own
  ``QuantumTLS.transmit_priority_action`` took an assumed sample; this reads
  the live value instead) plus the scenario-resolved noise model. No pool
  state, no message content, feeds the KAK-viable decision — exactly v1's
  ``KAKThreeStage.is_channel_compatible`` contract, ported verbatim as
  ``kak_math.is_channel_compatible``.

* **Ping-Pong interleave: DELIBERATELY NOT PORTED.** Ping-Pong IDS
  is deferred (mostly redundant with BB84's own live QBER-based eavesdrop
  detection). v1's ``QuantumTLS._transmit_with_kak`` interleaved Ping-Pong
  probes and could abort-to-fallback on >20% detection; with no Ping-Pong
  detector built here, :meth:`QSDCKakProtocol.transmit_priority_action`
  goes straight from ``is_channel_compatible`` to success/fallback. This is a
  documented, approved scope cut, not a silent omission.

* **The structural fix (mandatory): before this module, nothing in v2 ever called
  ``QKDKeyPool.consume()``** — key-exhaustion harm was modeled purely via
  QBER -> latency/loss (``quam.comms``), leaving the pool a write-only
  accounting object. This module gives the pool its FIRST real consumer on
  BOTH the fallback branch here AND the classical baseline
  (:class:`ClassicalPriorityActionProtocol` below), via
  :meth:`AnalyticQuantumLinkProvider.get_pool` (the narrow read accessor
  added for this purpose). On the KAK-viable branch, ``pool.consume()`` is
  called ZERO times — a structural guarantee, matching v1's own
  ``key_bits_consumed: 0`` constant, now real rather than narrative: a
  scenario can show ``pool.level_bits`` is EXACTLY unchanged across a
  keyless KAK send, and REALLY drained across a classical/fallback send.

* **Framing (must not be overclaimed)**: KAK gives keyless
  transmission WHEN THE CHANNEL QBER PERMITS (``qber <= kak_math.
  MAX_SINGLE_PASS_QBER``, ~3.8%, THIS PROJECT'S OWN derived default — see
  ``kak_math`` module docstring for the full citation correction), with a
  graceful degrade to the SAME keyed path a classical send would use
  otherwise. It does NOT always avoid key exhaustion — once QBER has risen
  past threshold (e.g. mid ``KeyExhaustionAttack``), KAK's fallback branch
  costs exactly what the classical path costs.

No ground-truth peeking: nothing in this module reads ``msg.is_attack`` /
``msg.attack_label`` to decide anything — the KAK-viable/fallback decision
depends only on the genuinely-observable ``world.quantum.link_qber`` and the
scenario's noise-model configuration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple
import random

from ...comms.messages import Message, MsgType
from ...quantum.analytic import QKDKeyPool, resolve_noise_model
from ...quantum.primitives.kak_math import (
    COMPATIBLE_NOISE_MODELS,
    KAK_EXTRA_LATENCY_FACTOR,
    MAX_SINGLE_PASS_QBER,
    compute_effective_qber,
    compute_transmission_cost,
    estimate_fallback_key_bits,
    is_channel_compatible,
)
from ..message_classes import MessageClassId, get_message_class
from ..protocol import Protocol, register_protocol

#: Callable a runner/scenario binds AFTER both the quantum provider and this
#: protocol exist (avoids ordering-dependent construction):
#: ``link -> QKDKeyPool | None``.
KeyPoolLookup = Callable[[str], Optional[QKDKeyPool]]


# ---------------------------------------------------------------------------
# QSDC/KAK — keyless-when-viable PRIORITY_ACTION transport
# ---------------------------------------------------------------------------

@register_protocol("qsdc_kak")
class QSDCKakProtocol(Protocol):
    """KAK-three-stage-first, classically-keyed-fallback PRIORITY_ACTION transport.

    Direct port of v1's ``QuantumTLS.transmit_priority_action`` real public
    interface (``quam_microgrid/quam/quantum_protocols.py`` lines 666-786),
    rewired onto v2's real ``world.quantum`` +
    real ``QKDKeyPool``:

    * ``qber = world.quantum.link_qber.get(link)`` — REAL per-tick value.
    * ``noise_model`` — resolved ONCE at construction from the SAME
      scenario-level ``quantum_noise_model`` param every other federate
      resolves it from (``quam.quantum.analytic.resolve_noise_model``); v2
      has no per-link noise model, so this is deliberately not per-tick.
    * On KAK-viable: zero calls to ``pool.consume()`` (structural).
    * On fallback: ``pool.consume(estimate_fallback_key_bits(...))``, i.e.
      the SAME cost :class:`ClassicalPriorityActionProtocol` pays for an
      equivalent send — KAK degrades TO the classical path, never below it.

    This class is deliberately NOT driven by ``on_tick`` polling: a
    PRIORITY_ACTION transmission is an EVENT (an emergency command being
    sent right now), so the caller (a scenario harness, or eventually a
    higher-level controller protocol) calls
    :meth:`transmit_priority_action` directly, exactly like v1's own
    ``QuantumTLS`` was called directly rather than polled. ``on_tick``
    returns ``[]`` unconditionally; ``on_message`` is a pass-through no-op.
    """

    name = "qsdc_kak"

    def __init__(
        self,
        noise_model: str = "depolarizing",
        kak_max_qber: float = MAX_SINGLE_PASS_QBER,
        key_pool_lookup: Optional[KeyPoolLookup] = None,
        rng: Optional[random.Random] = None,
        proto_name: Optional[str] = None,
    ) -> None:
        super().__init__(name=proto_name)
        self.noise_model = str(resolve_noise_model(noise_model).value)
        self.kak_max_qber = float(kak_max_qber)
        self.key_pool_lookup = key_pool_lookup
        self.rng = rng if rng is not None else random.Random()

        # Statistics (mirrors v1 QuantumTLS.stats shape, extended with the
        # real pool-consumption counters.
        self.stats: Dict[str, int] = {
            "transmissions_attempted": 0,
            "transmissions_kak_success": 0,
            "transmissions_fallback": 0,
            "transmissions_failed": 0,
            "fallback_pool_consume_ok": 0,
            "fallback_pool_consume_failed": 0,
        }

    # ------------------------------------------------------------------
    def transmit_priority_action(
        self,
        msg: Message,
        link: str,
        t_s: float,
        world: Any,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Attempt KAK-first transmission of a PRIORITY_ACTION message.

        Returns ``(success, protocol_used, metrics)``, mirroring v1's
        ``QuantumTLS.transmit_priority_action`` return contract exactly.
        ``protocol_used`` is one of ``"kak_three_stage"`` (keyless success),
        ``"classical_fallback"`` (QBER too high or pool starved — the
        message still gets tagged for delivery but the caller/acceptance
        test can read ``metrics["fallback_pool_ok"]`` to see whether the key
        draw itself succeeded), or ``"error"`` (wrong message type).
        """
        self.stats["transmissions_attempted"] += 1

        if msg.msg_type != MsgType.PRIORITY_ACTION:
            return False, "error", {"error": "not_priority_action"}

        qber_map = getattr(world.quantum, "link_qber", {}) or {}
        qber = float(qber_map.get(link, 1.0))  # unknown link -> treat as maximally noisy (fail-safe)

        kak_ok, kak_reason = is_channel_compatible(qber, self.noise_model, self.kak_max_qber)

        message_bits = int(msg.size_bytes) * 8
        cost = compute_transmission_cost(message_bits)
        qber_effective = compute_effective_qber(qber)

        if kak_ok:
            # -- KAK-viable: keyless. ZERO calls to any pool.consume(). ----
            self.stats["transmissions_kak_success"] += 1
            extra_latency_ms = self._extra_latency_ms()
            msg.payload = msg.payload or {}
            msg.payload["kak_extra_latency_ms"] = extra_latency_ms
            msg.payload["kak_protocol"] = "kak_three_stage"
            return True, "kak_three_stage", {
                "protocol": "kak_three_stage",
                "channel_passes": cost["channel_passes"],
                "total_qubits": cost["total_qubits"],
                "key_bits_consumed": 0,
                "qber_single_pass": qber,
                "qber_effective": qber_effective,
                "kak_extra_latency_ms": extra_latency_ms,
                "fallback_reason": "",
            }

        # -- KAK not viable this tick: fall back to the classically-keyed
        #    path, drawing REAL bits from the REAL pool (correction 4). -----
        self.stats["transmissions_fallback"] += 1
        fallback_bits = estimate_fallback_key_bits(msg.size_bytes)
        pool = self.key_pool_lookup(link) if self.key_pool_lookup is not None else None
        consumed_ok = False
        if pool is not None:
            consumed_ok = pool.consume(fallback_bits)
        if consumed_ok:
            self.stats["fallback_pool_consume_ok"] += 1
        else:
            self.stats["fallback_pool_consume_failed"] += 1

        msg.payload = msg.payload or {}
        msg.payload["kak_extra_latency_ms"] = 0.0
        msg.payload["kak_protocol"] = "classical_fallback"
        return True, "classical_fallback", {
            "protocol": "classical_fallback",
            "kak_failed_reason": kak_reason,
            "key_bits_required": fallback_bits,
            "fallback_pool_ok": consumed_ok,
            "qber_single_pass": qber,
            "qber_effective": qber_effective,
            "fallback_reason": kak_reason,
        }

    def _extra_latency_ms(self) -> float:
        """KAK's 3x-pass latency penalty, in ms, as an explicit payload field.

        This is tracked SEPARATELY from
        ``Message.deadline_ms`` (left at the existing PRIORITY_ACTION class
        budget, so classical-vs-KAK stay comparable on the SAME deadline)
        rather than silently inflating the deadline, which would be an
        unprincipled thumb on the scale.

        Model: a KAK send takes 3 physical channel traversals (Alice->Bob,
        Bob->Alice, Alice->Bob again) instead of the ONE traversal a
        classical/fallback send needs; the comms layer (``LayeredCommsProvider``)
        already accounts for one traversal's worth of latency via the normal
        per-hop delivery model. This method reports the 2 EXTRA traversals'
        worth of latency, each traversal costing the message class's own
        one-way budget (``get_message_class(PRIORITY_ACTION's class).
        max_latency_ms`` -- the GOOSE class, 3 ms, per
        ``quam/proto/message_classes.py``) as the per-pass base unit:
        ``extra_ms = (KAK_EXTRA_LATENCY_FACTOR - 1) * base_pass_ms``.
        Explicit, cited-as-a-default model (not literature), consistent with
        the module's overall citation-honesty discipline.
        """
        base_pass_ms = float(get_message_class(MessageClassId.GOOSE).max_latency_ms)
        return (KAK_EXTRA_LATENCY_FACTOR - 1.0) * base_pass_ms

    # ------------------------------------------------------------------
    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        return []

    def on_message(self, msg: Message, net: Any = None) -> List[Message]:
        return []

    def get_stats(self) -> Dict[str, Any]:
        total = max(1, self.stats["transmissions_attempted"])
        return {
            **self.stats,
            "kak_success_rate": self.stats["transmissions_kak_success"] / total,
            "fallback_rate": self.stats["transmissions_fallback"] / total,
        }

    def reset(self) -> None:
        super().reset()
        for k in self.stats:
            self.stats[k] = 0


# ---------------------------------------------------------------------------
# Classical baseline — the SAME real pool cost, for the priority_action_protocol
# ="classical" comparison arm.
# ---------------------------------------------------------------------------

class ClassicalPriorityActionProtocol:
    """Classical/BB84-keyed PRIORITY_ACTION transport (the comparison baseline).

    NOT a ``Protocol`` subclass (it emits nothing on ``on_tick``/``on_message``
    — like :class:`QSDCKakProtocol`, it is called directly for one message at
    a time) — a small, explicit stand-in so ``priority_action_protocol=
    "classical"`` has a REAL, measurable pool cost to compare KAK against, per
    the fact that NOTHING in v2 drew from the pool for ANY
    message before this transport existed: without this, comparing
    "classical" against KAK-fallback would show a phantom-zero-vs-real-cost
    difference that has nothing to do with KAK's actual value proposition.
    This class ALWAYS draws ``estimate_fallback_key_bits(size_bytes)`` from
    the real per-link pool, succeeding or failing exactly like
    :class:`QSDCKakProtocol`'s own fallback branch would on the same link —
    making "classical" and "KAK-fallback" behave IDENTICALLY, as they should
    (KAK degrades TO the classical path, never below it).
    """

    name = "classical_priority_action"

    def __init__(self, key_pool_lookup: Optional[KeyPoolLookup] = None) -> None:
        self.key_pool_lookup = key_pool_lookup
        self.stats: Dict[str, int] = {
            "transmissions_attempted": 0,
            "pool_consume_ok": 0,
            "pool_consume_failed": 0,
        }

    def transmit_priority_action(
        self,
        msg: Message,
        link: str,
        t_s: float,
        world: Any,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        self.stats["transmissions_attempted"] += 1
        if msg.msg_type != MsgType.PRIORITY_ACTION:
            return False, "error", {"error": "not_priority_action"}

        fallback_bits = estimate_fallback_key_bits(msg.size_bytes)
        pool = self.key_pool_lookup(link) if self.key_pool_lookup is not None else None
        consumed_ok = pool.consume(fallback_bits) if pool is not None else False
        if consumed_ok:
            self.stats["pool_consume_ok"] += 1
        else:
            self.stats["pool_consume_failed"] += 1

        msg.payload = msg.payload or {}
        msg.payload["kak_extra_latency_ms"] = 0.0
        msg.payload["kak_protocol"] = "classical"
        return True, "classical", {
            "protocol": "classical",
            "key_bits_required": fallback_bits,
            "fallback_pool_ok": consumed_ok,
        }

    def reset(self) -> None:
        for k in self.stats:
            self.stats[k] = 0


__all__ = [
    "KeyPoolLookup",
    "QSDCKakProtocol",
    "ClassicalPriorityActionProtocol",
]
