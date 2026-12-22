"""Message-class registry for QuAM v2.

The *message class* is the protocol/timing envelope an application message
travels in. It is deliberately separate from :class:`quam.comms.messages.Message`
(the concrete per-message record): a ``MessageClass`` is the immutable
specification (latency budget, priority, multicast, auth need, size, tier) shared
by every message of that protocol, whereas a ``Message`` is one instance whose
``deadline_ms`` / ``priority`` / ``size_bytes`` / ``requires_auth`` fields are
*stamped from* its class.

Values are the source-of-truth from ``docs/NETWORK_ARCHITECTURE.md`` §2:

    | Flow                         | Protocol        | Latency budget    | Tier      |
    |------------------------------|-----------------|-------------------|-----------|
    | Field trip/interlock IED<->IED | GOOSE (61850) | <= 3 ms (Type 1A) | primary   |
    | Sampled V/I sensor->IED      | Sampled Values  | sub-ms streaming  | primary   |
    | PMU -> PDC -> MGCC           | IEEE C37.118    | 10-100 ms         | secondary |
    | MGCC <-> field devices       | MMS (61850)     | 100 ms - 1 s      | secondary |
    | DERMS/DSO <-> MGCC <-> DER    | DNP3 / 2030.5   | seconds-minutes   | tertiary  |

Range -> single number convention (documented so the self-test can assert a
concrete budget): ``max_latency_ms`` is the **worst-case upper bound** of the
budget (the deadline a message of this class must meet), i.e.

    GOOSE 3, SV 1 (sub-ms -> 1 ms cap), C37.118 100, MMS 1000, DNP3 60000,
    IEEE 2030.5 60000.

This module has **no** dependency on ``quam.net`` or ``quam.proto.protocol`` so it
can be imported in isolation. It reuses (does not modify) the enums and record
from :mod:`quam.comms.messages`.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional

from ..comms.messages import Message, MsgType


# ---------------------------------------------------------------------------
# Tier + identifier enums
# ---------------------------------------------------------------------------

class MessageTier(str, Enum):
    """Control tier a message class belongs to (NETWORK_ARCHITECTURE §1/§2).

    * ``PRIMARY``   — local field/measurement, us-ms (GOOSE, Sampled Values).
    * ``SECONDARY`` — networked control / WAMS, 10 ms-1 s (C37.118, MMS).
    * ``TERTIARY``  — coordination / markets, seconds-minutes (DNP3, 2030.5).
    """

    PRIMARY = "primary"
    SECONDARY = "secondary"
    TERTIARY = "tertiary"


class MessageClassId(str, Enum):
    """Stable identifiers for the six modelled protocol message classes."""

    GOOSE = "GOOSE"
    SAMPLED_VALUES = "SAMPLED_VALUES"
    C37_118 = "C37_118"
    MMS = "MMS"
    DNP3 = "DNP3"
    IEEE_2030_5 = "IEEE_2030_5"


# ---------------------------------------------------------------------------
# Message class specification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MessageClass:
    """Immutable protocol/timing envelope for a family of messages.

    Attributes
    ----------
    class_id:
        The :class:`MessageClassId` this record specifies.
    protocol:
        Human-readable protocol name (e.g. ``"GOOSE (IEC 61850)"``).
    max_latency_ms:
        Worst-case one-way delivery budget in **integer milliseconds**, matching
        the units of :attr:`quam.comms.messages.Message.deadline_ms`. A message of
        this class delivered later than this is late (misses its deadline).
    priority:
        Integer scheduling priority, **higher = more urgent** (so GOOSE > SV >
        C37.118 > MMS > DNP3/2030.5). Compatible with
        :attr:`quam.comms.messages.Message.priority`.
    multicast:
        Whether the class is natively multicast/publish-subscribe (GOOSE, SV,
        2030.5 group) vs point-to-point (C37.118 stream, MMS, DNP3).
    requires_auth:
        Whether the class carries an authenticated/command semantic that a
        defense gate must verify (control-bearing or safety-critical classes).
    typical_bytes:
        Representative application-payload size (bytes) for serialization/latency
        estimates. Bandwidth is modest (~KB/s per edge; §2), so these are small.
    tier:
        The :class:`MessageTier` (primary/secondary/tertiary).
    map_msg_type:
        The nearest :class:`quam.comms.messages.MsgType` a message of this class
        maps to, so example protocols can emit real ``Message`` records.
    notes:
        Free-text provenance / interpretation note for the budget.
    """

    class_id: MessageClassId
    protocol: str
    max_latency_ms: int
    priority: int
    multicast: bool
    requires_auth: bool
    typical_bytes: int
    tier: MessageTier
    map_msg_type: MsgType
    notes: str = ""

    def stamp(
        self,
        msg_id: int,
        created_ms: int,
        src: str,
        dst: str,
        *,
        payload: Optional[Dict] = None,
        is_attack: bool = False,
        attack_label: str = "",
        injection_node: Optional[str] = None,
        size_bytes: Optional[int] = None,
    ) -> Message:
        """Create a :class:`Message` carrying this class's envelope.

        The returned message's ``deadline_ms`` / ``priority`` / ``size_bytes`` /
        ``requires_auth`` are taken from the class, and its ``payload`` records
        the originating ``message_class`` id so downstream consumers (and the
        self-test) can recover the class from a delivered message.
        """
        pl: Dict = dict(payload or {})
        pl.setdefault("message_class", self.class_id.value)
        return Message(
            msg_id=msg_id,
            created_ms=int(created_ms),
            src=src,
            dst=dst,
            msg_type=self.map_msg_type,
            priority=self.priority,
            deadline_ms=self.max_latency_ms,
            size_bytes=int(size_bytes if size_bytes is not None else self.typical_bytes),
            requires_auth=self.requires_auth,
            is_attack=is_attack,
            attack_label=attack_label,
            injection_node=injection_node,
            payload=pl,
        )


# ---------------------------------------------------------------------------
# The registry (values per NETWORK_ARCHITECTURE §2)
# ---------------------------------------------------------------------------
#
# Priorities are laid out on a 0..100 scale, highest = most urgent, matching the
# tier ordering primary > secondary > tertiary and the intra-tier latency order.
#
# Justification (B4): §2 assigns no numeric priorities, so this scale is a
# modelling choice, not a transcribed value. It is grounded in the IEC 61850
# message performance classes (Type 1A protection > Type 1B > slow-periodic;
# IEC 61850-5 / 61850-90-4), which rank protection (GOOSE) above measurement/WAMS
# above control/SCADA — exactly the ordering below. The absolute numbers are
# arbitrary but only their *order* is used (a strict ranking, asserted in the
# self-test); they are the natural network-layer analogue of IEEE 802.1Q/PCP
# priority tagging of GOOSE/SV traffic on a substation LAN.

MESSAGE_CLASSES: Dict[MessageClassId, MessageClass] = {
    MessageClassId.GOOSE: MessageClass(
        class_id=MessageClassId.GOOSE,
        protocol="GOOSE (IEC 61850)",
        max_latency_ms=3,           # §2: <= 3 ms (Type 1A trip/interlock)
        priority=100,               # most urgent class (protection)
        multicast=True,             # IEC 61850 GOOSE is L2 multicast pub/sub
        requires_auth=True,         # trip/interlock command -> must be verified
        typical_bytes=120,          # small L2 status frame
        tier=MessageTier.PRIMARY,
        map_msg_type=MsgType.PRIORITY_ACTION,
        notes="IEC 61850 GOOSE Type 1A protection trip; budget is the 3 ms hard cap.",
    ),
    MessageClassId.SAMPLED_VALUES: MessageClass(
        class_id=MessageClassId.SAMPLED_VALUES,
        protocol="Sampled Values (IEC 61850-9-2)",
        max_latency_ms=1,           # §2: sub-ms streaming -> 1 ms cap
        priority=90,                # primary streaming, just below protection
        multicast=True,             # SV is multicast sample streaming
        requires_auth=False,        # raw measurement stream, not a command
        typical_bytes=150,          # one SV ASDU
        tier=MessageTier.PRIMARY,
        map_msg_type=MsgType.TELEMETRY,
        notes="Sensor->IED sampled V/I; 'sub-ms streaming' modelled as a 1 ms cap.",
    ),
    MessageClassId.C37_118: MessageClass(
        class_id=MessageClassId.C37_118,
        protocol="IEEE C37.118 (synchrophasor)",
        max_latency_ms=100,         # §2: 10-100 ms, time-synced -> 100 ms upper bound
        priority=70,                # secondary WAMS telemetry
        multicast=False,            # PMU->PDC->MGCC point-to-point stream
        requires_auth=False,        # phasor telemetry (FDI-protected elsewhere)
        typical_bytes=200,          # a synchrophasor frame
        tier=MessageTier.SECONDARY,
        map_msg_type=MsgType.TELEMETRY,
        notes="PMU->PDC->MGCC WAMS; budget is the 100 ms upper bound of 10-100 ms.",
    ),
    MessageClassId.MMS: MessageClass(
        class_id=MessageClassId.MMS,
        protocol="MMS (IEC 61850)",
        max_latency_ms=1000,        # §2: 100 ms - 1 s -> 1000 ms upper bound
        priority=60,                # secondary control setpoints
        multicast=False,            # client/server (MGCC <-> field device)
        requires_auth=True,         # control/config command -> verify
        typical_bytes=300,          # a small MMS PDU
        tier=MessageTier.SECONDARY,
        map_msg_type=MsgType.CONTROL_SETPOINT,
        notes="MGCC<->field devices; budget is the 1 s upper bound of 100 ms-1 s.",
    ),
    MessageClassId.DNP3: MessageClass(
        class_id=MessageClassId.DNP3,
        protocol="DNP3",
        max_latency_ms=60000,       # §2: seconds-minutes -> 60 s upper bound
        priority=40,                # tertiary coordination
        multicast=False,            # master/outstation polling
        requires_auth=True,         # SCADA control -> verify
        typical_bytes=250,          # a DNP3 application fragment
        tier=MessageTier.TERTIARY,
        map_msg_type=MsgType.CONTROL_SETPOINT,
        notes="DERMS/DSO<->MGCC SCADA; 'seconds-minutes' modelled as a 60 s cap.",
    ),
    MessageClassId.IEEE_2030_5: MessageClass(
        class_id=MessageClassId.IEEE_2030_5,
        protocol="IEEE 2030.5 (SEP2)",
        max_latency_ms=60000,       # §2: seconds-minutes -> 60 s upper bound
        priority=40,                # tertiary coordination (peer of DNP3)
        multicast=True,             # group DER dispatch / function sets
        requires_auth=True,         # DER command over IP -> verify
        typical_bytes=512,          # an XML/EXI SEP2 resource
        tier=MessageTier.TERTIARY,
        map_msg_type=MsgType.CONTROL_SETPOINT,
        notes="DERMS/DSO<->MGCC<->DER over IP; 'seconds-minutes' modelled as 60 s.",
    ),
}


# ---------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------

def get_message_class(class_id) -> MessageClass:
    """Return the :class:`MessageClass` for ``class_id``.

    ``class_id`` may be a :class:`MessageClassId` or its string value
    (e.g. ``"GOOSE"``). Raises ``KeyError`` for an unknown id.
    """
    if isinstance(class_id, MessageClassId):
        key = class_id
    else:
        key = MessageClassId(str(class_id))
    return MESSAGE_CLASSES[key]


def message_class_of(msg: Message) -> Optional[MessageClass]:
    """Recover the :class:`MessageClass` a delivered ``Message`` was stamped with.

    Reads the ``message_class`` marker written by :meth:`MessageClass.stamp`.
    Returns ``None`` if the message was not stamped by this module.
    """
    cid = msg.payload.get("message_class")
    if cid is None:
        return None
    try:
        return get_message_class(cid)
    except (KeyError, ValueError):
        return None


def all_message_classes() -> List[MessageClass]:
    """All registered message classes, in registry order."""
    return list(MESSAGE_CLASSES.values())


__all__ = [
    "MessageTier",
    "MessageClassId",
    "MessageClass",
    "MESSAGE_CLASSES",
    "get_message_class",
    "message_class_of",
    "all_message_classes",
]
