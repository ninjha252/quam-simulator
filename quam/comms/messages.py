"""Shared message / control data model for QuAM v2.

Ported (cleaned) from v1 ``quam_microgrid/quam/model.py``. This module is the
**single source of truth** for the message schema that the comms, threats and
defenses subpackages exchange. Keep it self-contained: it imports nothing from
other ``quam`` subpackages (``quam.core`` is permitted but not currently
needed), so threats/defenses can do ``from quam.comms.messages import ...``
without pulling in the network model or the provider.

What changed vs v1:
  * Dropped the power-domain types that lived alongside the message model in
    v1 ``model.py`` (``MicrogridParams``, ``MicrogridState``, ``SimpleDCPowerFlow``,
    ``FrequencyDynamics``, ``WLSStateEstimator``, energy records, cost model).
    Those belong to the power/quantum domains, not comms.
  * Kept the message schema, delivery-status enum, operational mode/action enums
    and the control-action / decision dataclasses verbatim in spirit, plus the
    small message-parsing helpers, which threats/defenses will reuse.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


# ---------------------------------------------------------------------------
# Message types and delivery statuses
# ---------------------------------------------------------------------------

class MsgType(str, Enum):
    """Kind of application-layer message crossing the network."""

    TELEMETRY = "telemetry"
    CONTROL_SETPOINT = "control_setpoint"
    PRIORITY_ACTION = "priority_action"
    QAN_NOTIFY = "qan_notify"
    COVER = "cover"


class DeliveryStatus(str, Enum):
    """Terminal (or initial) delivery state of a message."""

    CREATED = "created"
    DELIVERED_ON_TIME = "delivered_on_time"
    DELIVERED_LATE = "delivered_late"
    DROPPED_LOSS = "dropped_loss"
    DROPPED_NO_KEYS = "dropped_no_keys"
    DROPPED_EXPIRED = "dropped_expired"
    DROPPED_BLOCKED = "dropped_blocked"  # defense gate rejected the message


# ---------------------------------------------------------------------------
# Operational modes & control actions
# ---------------------------------------------------------------------------

class GridMode(str, Enum):
    """Operating mode of a microgrid node."""

    GRID_TIED = "grid_tied"
    ISLANDED = "islanded"
    RESTORATION = "restoration"
    QUARANTINE = "quarantine"  # attack isolation


class ActionType(str, Enum):
    """Discrete control actions a controller can command."""

    SHED_LOAD_EMERGENCY = "shed_load_emergency"
    RESTORE_LOAD = "restore_load"
    ISLAND_NOW = "island_now"
    RECONNECT_GRID = "reconnect_grid"
    OPEN_TIELINE = "open_tieline"
    CLOSE_TIELINE = "close_tieline"
    QUARANTINE = "quarantine"


@dataclass(frozen=True)
class ControlAction:
    """A decoded control command extracted from a message payload."""

    action_type: ActionType
    target_shed_frac: Optional[float] = None
    duration_s: Optional[int] = None
    reason: str = ""


@dataclass(frozen=True)
class ActionDecision:
    """Defense-gate verdict on a control action: ``allow`` | ``block`` | ``ignore``."""

    decision: str
    reason: str = ""


# ---------------------------------------------------------------------------
# Message schema
# ---------------------------------------------------------------------------

@dataclass
class Message:
    """A single application message routed across the comms network.

    Timestamps are integer milliseconds of simulation time. ``status`` and the
    ``delivered_*`` / latency fields are filled in by the network model as the
    message is delivered or dropped.
    """

    msg_id: int
    created_ms: int
    src: str
    dst: str
    msg_type: MsgType

    priority: int
    deadline_ms: int
    size_bytes: int

    requires_auth: bool = False
    requires_anon: bool = False

    is_attack: bool = False
    attack_label: str = ""

    # Node-level attacker: physical injection point differs from the forged src.
    injection_node: Optional[str] = None

    delivered_ms: Optional[int] = None
    status: DeliveryStatus = DeliveryStatus.CREATED
    drop_reason: str = ""
    total_latency_ms: Optional[int] = None
    key_wait_ms: int = 0

    payload: Dict[str, Any] = field(default_factory=dict)

    def mark_delivered(self, delivered_ms: int) -> None:
        """Record delivery and classify on-time vs late against the deadline."""
        self.delivered_ms = delivered_ms
        self.total_latency_ms = delivered_ms - self.created_ms
        if self.total_latency_ms <= self.deadline_ms:
            self.status = DeliveryStatus.DELIVERED_ON_TIME
        else:
            self.status = DeliveryStatus.DELIVERED_LATE

    def mark_dropped(self, status: DeliveryStatus, reason: str) -> None:
        """Record a drop with its reason; clears any delivery timing."""
        self.status = status
        self.drop_reason = reason
        self.delivered_ms = None
        self.total_latency_ms = None

    @property
    def is_control(self) -> bool:
        """True for control-bearing message types (setpoints / priority actions)."""
        return self.msg_type in (MsgType.CONTROL_SETPOINT, MsgType.PRIORITY_ACTION)


# ---------------------------------------------------------------------------
# Parsing helpers (ported from v1 model.py)
# ---------------------------------------------------------------------------

def parse_action_from_message(msg: Message) -> Optional[ControlAction]:
    """Decode a :class:`ControlAction` from a message payload, or ``None``.

    Mirrors v1: ``CONTROL_SETPOINT`` carries ``shed_frac_target``; legitimate
    ``PRIORITY_ACTION`` uses ``shed_frac_target`` while attack traffic uses
    ``forced_shed_frac`` (defaulting to no shedding so legit commands don't
    accidentally impose a large forced-shed).
    """
    if msg.msg_type == MsgType.CONTROL_SETPOINT:
        if "shed_frac_target" not in msg.payload:
            return None
        try:
            target = float(msg.payload.get("shed_frac_target"))
        except (TypeError, ValueError):
            return None
        return ControlAction(
            action_type=ActionType.SHED_LOAD_EMERGENCY,
            target_shed_frac=target,
            duration_s=0,
            reason="control_setpoint",
        )

    if msg.msg_type == MsgType.PRIORITY_ACTION:
        act = msg.payload.get("action", None)
        if act is None:
            return None
        try:
            act_t = ActionType(str(act))
        except ValueError:
            return None

        if act_t == ActionType.SHED_LOAD_EMERGENCY:
            frac = msg.payload.get(
                "shed_frac_target",
                msg.payload.get("forced_shed_frac", 0.0),
            )
            dur = msg.payload.get(
                "duration_s",
                msg.payload.get("harm_duration_s", 0),
            )
            try:
                frac_f = float(frac)
            except (TypeError, ValueError):
                frac_f = 0.0
            try:
                dur_i = int(dur)
            except (TypeError, ValueError):
                dur_i = 0
            return ControlAction(
                action_type=act_t,
                target_shed_frac=frac_f,
                duration_s=dur_i,
                reason="priority_action_shed",
            )

        if act_t == ActionType.RESTORE_LOAD:
            return ControlAction(action_type=act_t, reason="priority_action_restore")

        if act_t in (
            ActionType.ISLAND_NOW,
            ActionType.RECONNECT_GRID,
            ActionType.OPEN_TIELINE,
            ActionType.CLOSE_TIELINE,
            ActionType.QUARANTINE,
        ):
            dur = msg.payload.get("duration_s", 60)
            return ControlAction(action_type=act_t, duration_s=dur, reason="priority_action_mode")

    return None


def should_ignore_as_stale(msg: Message, *, now_ms: int, staleness_ms: int) -> bool:
    """True if the message is undelivered or older than ``staleness_ms``."""
    if msg.delivered_ms is None:
        return True
    age_ms = now_ms - msg.created_ms
    return age_ms > staleness_ms


__all__ = [
    "MsgType",
    "DeliveryStatus",
    "GridMode",
    "ActionType",
    "ControlAction",
    "ActionDecision",
    "Message",
    "parse_action_from_message",
    "should_ignore_as_stale",
]
