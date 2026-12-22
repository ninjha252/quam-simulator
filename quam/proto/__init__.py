"""QuAM v2 protocol subpackage.

Two things live here:

1. **Message-class registry** (``message_classes``): the six modelled protocol
   envelopes — ``GOOSE, SAMPLED_VALUES, C37_118, MMS, DNP3, IEEE_2030_5`` — each
   with ``max_latency_ms``, ``priority``, ``multicast``, ``requires_auth``,
   ``typical_bytes`` and ``tier``, with values from ``docs/NETWORK_ARCHITECTURE.md``
   §2. A :class:`MessageClass` stamps its envelope onto a
   :class:`quam.comms.messages.Message`.

2. **Protocol SDK** (``protocol``): a :class:`Protocol` base class exposing the
   ``on_tick(t_s, net, world)`` / ``on_message(msg)`` hooks, plus a registry so
   new classical/quantum microgrid protocols are added without touching the core.
   Reference protocols (``examples``): :class:`C37118TelemetryProtocol` (periodic
   PMU->PDC->MGCC) and :class:`GooseTripProtocol` (event-driven).

Typical use::

    from quam.proto import get_message_class, C37118TelemetryProtocol
    goose = get_message_class("GOOSE")          # 3 ms, primary, multicast
    proto = C37118TelemetryProtocol(pmus=["pmu0"], pdc="pdc0", mgcc="mgcc0")
    msgs = proto.on_tick(t_s=0.0, net=my_topology, world=my_world)

This package does **not** import ``quam.net`` at load time (that package is built
in parallel); protocols use a duck-typed ``net`` topology object.
"""

from .message_classes import (
    MessageTier,
    MessageClassId,
    MessageClass,
    MESSAGE_CLASSES,
    get_message_class,
    message_class_of,
    all_message_classes,
)
from .protocol import (
    Protocol,
    PROTOCOL_REGISTRY,
    register_protocol,
    get_protocol,
    available_protocols,
)
from .examples import (
    C37118TelemetryProtocol,
    GooseTripProtocol,
    CongestionProtocol,
    SecondarySetpointProtocol,
)

__all__ = [
    # message classes
    "MessageTier",
    "MessageClassId",
    "MessageClass",
    "MESSAGE_CLASSES",
    "get_message_class",
    "message_class_of",
    "all_message_classes",
    # protocol SDK
    "Protocol",
    "PROTOCOL_REGISTRY",
    "register_protocol",
    "get_protocol",
    "available_protocols",
    # example protocols
    "C37118TelemetryProtocol",
    "GooseTripProtocol",
    "CongestionProtocol",
    "SecondarySetpointProtocol",
]
