"""Attacker observability model for QAN deanonymization.

Ported (cleaned) from v1 ``quam_microgrid/quam/threat.py`` (lines 487-512). The
attacker passively records :class:`Observation` events (message-creation metadata)
and, depending on its :class:`ObservationScope`, sees either *all* traffic
(``global``), only traffic touching a single node (``node_tap``), or only traffic
on one specific link (``edge_tap``).

This is the capability lattice the deanonymization study turns on:
``global >= node_tap >= edge_tap`` in how much an adversary can learn.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple


@dataclass
class Observation:
    """One passively-observed message-creation event (timing/volume metadata).

    ``link_u``/``link_v`` identify the physical link the message was seen on; a
    localized (node/edge) attacker can only act on observations carrying this
    link annotation. ``requires_anon`` marks traffic on the anonymized channel
    (the QAN cover + real-notify mix).
    """

    t_ms: int
    src: str
    dst: str
    msg_type: str
    size_bytes: int
    requires_anon: bool = False
    obs_channel: str = ""
    link_u: str = ""
    link_v: str = ""


class ObservationScope(str, Enum):
    """Attacker observability model for deanonymization."""

    GLOBAL = "global"
    NODE_TAP = "node_tap"
    EDGE_TAP = "edge_tap"


@dataclass
class AttackerObservationConfig:
    """What traffic the deanonymization attacker is allowed to see.

    * ``GLOBAL``  — every observation (a global passive adversary).
    * ``NODE_TAP``— only observations whose link touches ``tap_node``.
    * ``EDGE_TAP``— only observations on the exact (undirected) ``tap_edge``.
    """

    scope: ObservationScope = ObservationScope.GLOBAL
    tap_node: Optional[str] = None
    tap_edge: Optional[Tuple[str, str]] = None

    def __post_init__(self) -> None:
        # Canonicalise the tapped edge so (a, b) and (b, a) compare equal.
        if self.tap_edge is not None:
            a, b = self.tap_edge
            self.tap_edge = tuple(sorted((str(a), str(b))))

    def is_observable(self, obs: Observation) -> bool:
        """True if ``obs`` is visible to an attacker with this scope."""
        scope = self.scope
        if scope == ObservationScope.GLOBAL:
            return True

        # A localized attacker only acts on link-annotated observations.
        if not obs.link_u or not obs.link_v:
            return False

        if scope == ObservationScope.NODE_TAP:
            if not self.tap_node:
                return False
            return (obs.link_u == self.tap_node) or (obs.link_v == self.tap_node)

        if scope == ObservationScope.EDGE_TAP:
            if not self.tap_edge:
                return False
            return tuple(sorted((obs.link_u, obs.link_v))) == self.tap_edge

        return True


__all__ = [
    "Observation",
    "ObservationScope",
    "AttackerObservationConfig",
]
