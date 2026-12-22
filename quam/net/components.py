"""Typed network components for QuAM v2 — nodes and links.

The composable network model mirrors SeQUeNCe's pattern (see
``../../docs/NETWORK_ARCHITECTURE.md`` §4/§5): a network is declared as typed
components (vertices carrying a role + parameters) wired by typed links (edges
carrying a protocol + latency/loss budget). This module defines only the
component vocabulary; :mod:`quam.net.network` composes them into a graph and
:mod:`quam.net.builder` wires the standard 3-layer networked-microgrid topology.

Pure Python, no third-party dependencies. Dataclasses serialise to plain dicts
(``to_dict`` / ``from_dict``) so the whole network round-trips through JSON (and,
optionally, YAML) without a schema library.

Node roles (``NodeType``) and link media (``LinkType``) are taken verbatim from
the network architecture:

    NodeType = {DER_CTRL, IED, PMU, PDC, MGCC, DERMS}
    LinkType = {ETHERNET, FIBER, SERIAL, QUANTUM_CHANNEL}
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Tuple


# ---------------------------------------------------------------------------
# Node vocabulary
# ---------------------------------------------------------------------------

class NodeType(str, Enum):
    """Role of a device (vertex) in the networked-microgrid graph.

    The values span the three coupled layers of a networked microgrid
    (``NETWORK_ARCHITECTURE.md`` §1):

    * ``DERMS`` — coordination/tertiary: DERMS/DSO dispatch & markets.
    * ``MGCC``  — networked-control/secondary: one microgrid central controller
      per microgrid, forming an inter-MGCC peer group.
    * ``PDC``   — secondary/WAMS: phasor data concentrator aggregating PMUs.
    * ``PMU``   — field measurement: streams synchrophasors (C37.118) to the PDC.
    * ``IED``   — field protection: intelligent electronic device / relay
      exchanging GOOSE trips & interlocks.
    * ``DER_CTRL`` — field/primary: local DER controller (primary droop control).
    * ``HMI``   — operator/engineering workstation (G8). Populates the Operator
      enclave of Sandia SAND2013-5472, which was EMPTY in this device space
      until G8. Opt-in: only built when a scenario asks for it, so every
      pre-existing topology is unchanged.
    """

    DER_CTRL = "der_ctrl"
    IED = "ied"
    PMU = "pmu"
    PDC = "pdc"
    MGCC = "mgcc"
    DERMS = "derms"
    HMI = "hmi"


# String tier each node role primarily operates in (control hierarchy).
NODE_TIER: Dict["NodeType", str] = {
    NodeType.DERMS: "tertiary",
    NodeType.MGCC: "secondary",
    NodeType.PDC: "secondary",
    NodeType.PMU: "primary",
    NodeType.IED: "primary",
    NodeType.DER_CTRL: "primary",
    NodeType.HMI: "tertiary",   # supervisory / enterprise edge (Purdue L2-3)
}


@dataclass
class Node:
    """A typed vertex in the network.

    Attributes
    ----------
    id:
        Globally-unique node identifier (e.g. ``"derms"``, ``"mgcc.mg0"``,
        ``"der_ctrl.mg0.0"``). The builder uses a dotted ``role.mg{i}[.k]``
        convention, but any unique string is accepted.
    node_type:
        The device role (:class:`NodeType`).
    microgrid_id:
        The owning microgrid, e.g. ``"mg0"``. Coordination-layer nodes that are
        not owned by a single microgrid (the DERMS) use ``None``.
    params:
        Free-form per-device parameters (nameplate ratings, sample rate, PTP
        source, etc.). Kept open so later stages attach domain data without a
        schema change.
    """

    id: str
    node_type: NodeType
    microgrid_id: Any = None  # Optional[str]; str | None once py>=3.10
    params: Dict[str, Any] = field(default_factory=dict)

    @property
    def tier(self) -> str:
        """Control-hierarchy tier of this node's role."""
        return NODE_TIER.get(self.node_type, "unknown")

    def to_dict(self) -> Dict[str, Any]:
        """Plain-dict form (JSON/YAML friendly); enum stored as its value."""
        return {
            "id": self.id,
            "node_type": self.node_type.value,
            "microgrid_id": self.microgrid_id,
            "params": dict(self.params),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Node":
        """Inverse of :meth:`to_dict`."""
        return cls(
            id=d["id"],
            node_type=NodeType(d["node_type"]),
            microgrid_id=d.get("microgrid_id"),
            params=dict(d.get("params", {})),
        )


# ---------------------------------------------------------------------------
# Link vocabulary
# ---------------------------------------------------------------------------

class LinkType(str, Enum):
    """Physical medium of a link (edge).

    ``QUANTUM_CHANNEL`` marks edges federated to the quantum substrate
    (``QuantumLinkProvider`` -> SeQUeNCe); the classical media
    (``ETHERNET``/``FIBER``/``SERIAL``) are delivered by the classical comms
    provider.
    """

    ETHERNET = "ethernet"
    FIBER = "fiber"
    SERIAL = "serial"
    QUANTUM_CHANNEL = "quantum_channel"


@dataclass
class Link:
    """A typed undirected edge between two nodes.

    Attributes
    ----------
    a, b:
        Endpoint node ids. The pair is undirected; :meth:`endpoints` returns the
        canonical (sorted) tuple and :meth:`key` a canonical ``"a|b"`` string so
        a link is looked up regardless of endpoint order.
    link_type:
        Physical medium (:class:`LinkType`).
    latency_ms:
        Base one-way propagation/serialisation latency budget in milliseconds.
    bandwidth_bps:
        Link bandwidth in bits/second.
    loss:
        Per-message loss probability in ``[0, 1]`` (classical) or channel loss
        proxy (quantum).
    distance_km:
        Physical span; drives quantum-channel loss/delay.
    protocols_supported:
        Names of :mod:`quam.proto` message classes this link carries (e.g.
        ``["GOOSE", "SAMPLED_VALUES"]``). Advisory metadata for the protocol SDK;
        the builder populates it from the layer the edge belongs to.
    params:
        Free-form extra parameters (jitter, PTP domain, ...).
    """

    a: str
    b: str
    link_type: LinkType
    latency_ms: float = 0.0
    bandwidth_bps: float = 0.0
    loss: float = 0.0
    distance_km: float = 0.0
    protocols_supported: List[str] = field(default_factory=list)
    params: Dict[str, Any] = field(default_factory=dict)

    def endpoints(self) -> Tuple[str, str]:
        """Canonical (sorted) endpoint tuple — undirected identity."""
        return (self.a, self.b) if self.a <= self.b else (self.b, self.a)

    def key(self) -> str:
        """Canonical undirected key ``"a|b"`` (endpoints sorted)."""
        u, v = self.endpoints()
        return f"{u}|{v}"

    def other(self, node_id: str) -> str:
        """Return the endpoint that is not ``node_id`` (raises if not incident)."""
        if node_id == self.a:
            return self.b
        if node_id == self.b:
            return self.a
        raise ValueError(f"node {node_id!r} is not an endpoint of link {self.key()}")

    def to_dict(self) -> Dict[str, Any]:
        """Plain-dict form (JSON/YAML friendly); enum stored as its value."""
        return {
            "a": self.a,
            "b": self.b,
            "link_type": self.link_type.value,
            "latency_ms": self.latency_ms,
            "bandwidth_bps": self.bandwidth_bps,
            "loss": self.loss,
            "distance_km": self.distance_km,
            "protocols_supported": list(self.protocols_supported),
            "params": dict(self.params),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Link":
        """Inverse of :meth:`to_dict`."""
        return cls(
            a=d["a"],
            b=d["b"],
            link_type=LinkType(d["link_type"]),
            latency_ms=float(d.get("latency_ms", 0.0)),
            bandwidth_bps=float(d.get("bandwidth_bps", 0.0)),
            loss=float(d.get("loss", 0.0)),
            distance_km=float(d.get("distance_km", 0.0)),
            protocols_supported=list(d.get("protocols_supported", [])),
            params=dict(d.get("params", {})),
        )


__all__ = ["NodeType", "NODE_TIER", "Node", "LinkType", "Link"]
