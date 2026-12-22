"""Protocol SDK seam for QuAM v2.

This is the extension point the architecture calls for
(``NETWORK_ARCHITECTURE.md`` §5, mirroring SeQUeNCe's protocol-dev SDK): subclass
:class:`Protocol`, implement the ``on_tick`` / ``on_message`` hooks, and register
the class so scenarios can instantiate protocols by name **without touching the
core**. New classical *or* quantum microgrid protocols are added purely here.

Design
------
* ``on_tick(t_s, net, world)`` — periodic driver. Called once per simulation step
  with the wall-clock ``t_s`` (seconds), the network topology object ``net`` and
  the shared :class:`quam.core.interfaces.WorldState`. Returns the list of
  :class:`quam.comms.messages.Message` the protocol emits this tick (may be empty).
* ``on_message(msg, net=None)`` — reactive driver. Called when a message is
  delivered to a node this protocol owns; the (optional) topology ``net`` is
  threaded through so the protocol can route to / discover peers on delivery.
  Returns any follow-on messages (e.g. an event-driven trip in response to a
  fault flag). Default: emit nothing.

The ``net`` argument is intentionally **duck-typed**: this module does not import
``quam.net`` (built in parallel). A protocol only needs a topology exposing, at
minimum, ``neighbors(node) -> iterable`` and ``shortest_path(a, b) -> list`` (or a
``nodes`` collection); the self-test supplies a tiny inline stub with exactly that
surface, so ``quam.proto`` is importable and testable before ``quam.net`` lands.

Message ids are allocated per-protocol via :meth:`Protocol.emit`, which stamps a
:class:`~quam.proto.message_classes.MessageClass` onto the message so every
emitted message provably carries its class + latency budget.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Type

from ..comms.messages import Message
from .message_classes import MessageClass, MessageClassId, get_message_class


class Protocol:
    """Base class for a microgrid communication protocol.

    Subclasses override :meth:`on_tick` and/or :meth:`on_message`. Instances keep
    a small amount of state: their owning node(s), a monotonic message-id counter,
    and a log of everything they have emitted (useful for tests and metrics).
    """

    #: Stable protocol name; set on the subclass or overridden in ``__init__``.
    name: str = "protocol"

    def __init__(self, name: Optional[str] = None) -> None:
        if name is not None:
            self.name = name
        #: Monotonic per-protocol message-id source.
        self._next_msg_id: int = 0
        #: Every message this protocol has emitted (in order).
        self.emitted: List[Message] = []

    # ------------------------------------------------------------------
    # Emission helper
    # ------------------------------------------------------------------
    def emit(
        self,
        message_class,
        created_ms: int,
        src: str,
        dst: str,
        *,
        payload: Optional[Dict[str, Any]] = None,
        is_attack: bool = False,
        attack_label: str = "",
        injection_node: Optional[str] = None,
        size_bytes: Optional[int] = None,
    ) -> Message:
        """Stamp and record one message of ``message_class``.

        ``message_class`` may be a :class:`MessageClass`, a
        :class:`MessageClassId`, or its string value (e.g. ``"GOOSE"``). The
        returned message is appended to :attr:`emitted` and carries a fresh,
        per-protocol ``msg_id``.
        """
        mc = _resolve_class(message_class)
        msg = mc.stamp(
            msg_id=self._next_msg_id,
            created_ms=int(created_ms),
            src=src,
            dst=dst,
            payload=payload,
            is_attack=is_attack,
            attack_label=attack_label,
            injection_node=injection_node,
            size_bytes=size_bytes,
        )
        self._next_msg_id += 1
        self.emitted.append(msg)
        return msg

    # ------------------------------------------------------------------
    # Hooks (override in subclasses)
    # ------------------------------------------------------------------
    def on_tick(self, t_s: float, net: Any, world: Any) -> List[Message]:
        """Periodic hook. Return messages emitted this tick (default: none)."""
        return []

    def on_message(self, msg: Message, net: Any = None) -> List[Message]:
        """Reactive hook for a delivered message. Return follow-ons (default: none).

        ``net`` is the (optional, duck-typed) topology, threaded through so a
        reactive protocol can route to / discover peers on delivery. Callers that
        lack the topology may invoke ``on_message(msg)``; protocols that need it
        should also cache it from :meth:`on_tick`.
        """
        return []

    # ------------------------------------------------------------------
    def reset(self) -> None:
        """Clear emitted-message log and id counter (between runs)."""
        self._next_msg_id = 0
        self.emitted = []


def _resolve_class(message_class) -> MessageClass:
    """Coerce a MessageClass / MessageClassId / str into a MessageClass."""
    if isinstance(message_class, MessageClass):
        return message_class
    return get_message_class(message_class)


# ---------------------------------------------------------------------------
# Registry — add protocols without touching the core
# ---------------------------------------------------------------------------

PROTOCOL_REGISTRY: Dict[str, Type[Protocol]] = {}


def register_protocol(
    name_or_cls=None,
) -> Callable[[Type[Protocol]], Type[Protocol]]:
    """Register a :class:`Protocol` subclass under a name.

    Usable two ways::

        @register_protocol                     # uses cls.name
        class Foo(Protocol): name = "foo"

        @register_protocol("bar")              # explicit name
        class Bar(Protocol): ...

    Returns the class unchanged so it works as a decorator. Raises ``ValueError``
    on a duplicate name to catch accidental shadowing.
    """
    # Bare-decorator form: @register_protocol applied directly to a class.
    if isinstance(name_or_cls, type):
        cls = name_or_cls
        return _do_register(getattr(cls, "name", cls.__name__), cls)

    # Parameterised form: @register_protocol("name") -> returns the real decorator.
    explicit_name = name_or_cls

    def _decorator(cls: Type[Protocol]) -> Type[Protocol]:
        name = explicit_name if explicit_name is not None else getattr(cls, "name", cls.__name__)
        return _do_register(name, cls)

    return _decorator


def _do_register(name: str, cls: Type[Protocol]) -> Type[Protocol]:
    if not (isinstance(cls, type) and issubclass(cls, Protocol)):
        raise TypeError(f"register_protocol: {cls!r} is not a Protocol subclass")
    name = str(name)
    existing = PROTOCOL_REGISTRY.get(name)
    if existing is not None and existing is not cls:
        # Allow module reloads (same qualified name -> a fresh class object with
        # identical identity) to re-register; reject a genuinely different class
        # claiming an already-taken name so accidental shadowing still surfaces.
        same_identity = (
            existing.__module__ == cls.__module__
            and existing.__qualname__ == cls.__qualname__
        )
        if not same_identity:
            raise ValueError(f"protocol name already registered: {name!r}")
    PROTOCOL_REGISTRY[name] = cls
    return cls


def get_protocol(name: str) -> Type[Protocol]:
    """Return the registered protocol class for ``name`` (raises ``KeyError``)."""
    return PROTOCOL_REGISTRY[name]


def available_protocols() -> List[str]:
    """Sorted list of registered protocol names."""
    return sorted(PROTOCOL_REGISTRY.keys())


__all__ = [
    "Protocol",
    "PROTOCOL_REGISTRY",
    "register_protocol",
    "get_protocol",
    "available_protocols",
]
