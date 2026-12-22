"""QuAM v2 communication subpackage.

Exports the analytic comms provider and the shared message/control model. Other
subpackages (threats, defenses) import the message types from here:

    from quam.comms import Message, MsgType, ControlAction
    from quam.comms.messages import parse_action_from_message

The network/topology primitives are also re-exported for advanced use.
"""

from .messages import (
    MsgType,
    DeliveryStatus,
    GridMode,
    ActionType,
    ControlAction,
    ActionDecision,
    Message,
    parse_action_from_message,
    should_ignore_as_stale,
)
from .network import (
    LinkParams,
    Topology,
    build_topology,
    build_mgcc_topology,
    link_key,
)
from .provider import AnalyticCommsProvider
from .delivery import LayeredCommsProvider, ProtocolRunner

__all__ = [
    # provider
    "AnalyticCommsProvider",
    "LayeredCommsProvider",
    "ProtocolRunner",
    # message model
    "MsgType",
    "DeliveryStatus",
    "GridMode",
    "ActionType",
    "ControlAction",
    "ActionDecision",
    "Message",
    "parse_action_from_message",
    "should_ignore_as_stale",
    # network
    "LinkParams",
    "Topology",
    "build_topology",
    "build_mgcc_topology",
    "link_key",
]
