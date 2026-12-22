"""Integrity-KPI accounting for the defense gate.

Faithful port of the integrity branch of v1
``quam_microgrid/quam/metrics.py:Metrics.summarize_integrity`` (the message-level
fallback path, which classifies *all actionable control messages* by ground-truth
``is_attack`` so availability cost is captured even with no legitimate priority
actions).

Definitions (ported verbatim):

  * A decision is **"allowed"** iff it is one of ``{"allow", "applied"}``. Both
    ``"block"`` and ``"ignore"`` therefore count as *not allowed*.
  * ``false_allow_rate`` = allowed attacks / total attack actions  (integrity miss).
  * ``false_block_rate`` = blocked legit / total legit actions     (availability cost).
  * ``true_allow_rate``  = allowed legit / total legit actions.

The v1 ``Metrics`` also had an ``action_events`` branch (live applied-action log);
the gate-only port records ``(msg, ActionDecision)`` verdicts, which is exactly the
message-level branch v1 fell back to, so that is what we reproduce.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ..comms.messages import ActionDecision, Message, MsgType


_ALLOWED_DECISIONS = ("allow", "applied")


def _is_allowed(decision: str) -> bool:
    return str(decision).strip().lower() in _ALLOWED_DECISIONS


@dataclass
class IntegrityTally:
    """Running tally of gate verdicts on actionable control messages.

    Feed every actionable ``(Message, ActionDecision)`` to :meth:`record`; read
    cumulative integrity KPIs from :meth:`summary`.
    """

    # Per-class counts over all actionable control messages.
    attack_total: int = 0
    legit_total: int = 0
    attack_allowed: int = 0
    attack_blocked: int = 0
    legit_allowed: int = 0
    legit_blocked: int = 0

    # Priority-action-only counts (spoof acceptance is a v1 headline metric).
    pri_attack_total: int = 0
    pri_attack_allowed: int = 0
    pri_attack_blocked: int = 0
    pri_legit_total: int = 0

    # Verdict histogram (allow / block / ignore) for quick inspection.
    decision_hist: Dict[str, int] = field(default_factory=lambda: {"allow": 0, "block": 0, "ignore": 0})

    def record(self, msg: Message, decision: ActionDecision) -> None:
        """Record one gate verdict on an actionable control message."""
        d = str(decision.decision).strip().lower()
        self.decision_hist[d] = self.decision_hist.get(d, 0) + 1
        allowed = _is_allowed(d)

        is_attack = bool(msg.is_attack)
        is_priority = msg.msg_type == MsgType.PRIORITY_ACTION

        if is_attack:
            self.attack_total += 1
            if allowed:
                self.attack_allowed += 1
            else:
                self.attack_blocked += 1
            if is_priority:
                self.pri_attack_total += 1
                if allowed:
                    self.pri_attack_allowed += 1
                else:
                    self.pri_attack_blocked += 1
        else:
            self.legit_total += 1
            if allowed:
                self.legit_allowed += 1
            else:
                self.legit_blocked += 1
            if is_priority:
                self.pri_legit_total += 1

    @staticmethod
    def _ratio(num: int, den: int) -> float:
        return (num / den) if den else float("nan")

    def summary(self) -> Dict[str, Any]:
        """Cumulative integrity KPIs (mirrors v1 ``summarize_integrity``)."""
        return {
            "n_action_msgs": self.attack_total + self.legit_total,
            "n_attack_action_msgs": self.attack_total,
            "n_legit_action_msgs": self.legit_total,
            # Integrity miss / availability cost trade-off.
            "false_allow_rate": self._ratio(self.attack_allowed, self.attack_total),
            "false_block_rate": self._ratio(self.legit_blocked, self.legit_total),
            "true_allow_rate": self._ratio(self.legit_allowed, self.legit_total),
            # Spoof acceptance over PRIORITY_ACTION attacks only.
            "n_attack_priority_msgs": self.pri_attack_total,
            "n_legit_priority_msgs": self.pri_legit_total,
            "attack_priority_allow_rate": self._ratio(self.pri_attack_allowed, self.pri_attack_total),
            "attack_priority_block_rate": self._ratio(self.pri_attack_blocked, self.pri_attack_total),
            # Raw counts.
            "attack_allowed_count": self.attack_allowed,
            "attack_blocked_count": self.attack_blocked,
            "legit_allowed_count": self.legit_allowed,
            "legit_blocked_count": self.legit_blocked,
            "decision_hist": dict(self.decision_hist),
        }


def summarize_integrity(records: List[Tuple[Message, ActionDecision]]) -> Dict[str, Any]:
    """Convenience one-shot: tally a list of ``(Message, ActionDecision)`` and
    return the integrity summary. Equivalent to feeding each pair to an
    :class:`IntegrityTally`."""
    tally = IntegrityTally()
    for msg, decision in records:
        tally.record(msg, decision)
    return tally.summary()


__all__ = ["IntegrityTally", "summarize_integrity"]
