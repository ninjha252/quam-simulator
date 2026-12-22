"""QuAM v2 composable network model.

Typed components + a topology builder for the networked-microgrid cyber layer,
mirroring SeQUeNCe's composable-network pattern for the *classical* side (see
``../../docs/NETWORK_ARCHITECTURE.md`` §5). Zero third-party dependencies.

Vocabulary:

    from quam.net import (
        NodeType, Node, LinkType, Link,     # typed components
        Network,                            # the composable graph
        build_networked_microgrid,          # the 3-layer topology builder
    )

* :class:`Node` / :class:`NodeType` — vertices ``{DER_CTRL, IED, PMU, PDC, MGCC, DERMS}``.
* :class:`Link` / :class:`LinkType` — edges ``{ETHERNET, FIBER, SERIAL, QUANTUM_CHANNEL}``
  carrying a per-class latency/loss budget.
* :class:`Network` — ``add_node`` / ``add_link`` / ``neighbors`` / ``shortest_path``,
  per-microgrid ``microgrid_subgraph``, JSON (always) + YAML (optional) I/O, and
  ``describe`` (text / Graphviz ``dot``).
* :func:`build_networked_microgrid` — wire the DERMS <-> MGCC peer group <->
  per-MG field/power graph from the architecture doc.
"""

from .components import NodeType, NODE_TIER, Node, LinkType, Link
from .network import Network
from .builder import (
    build_networked_microgrid,
    feeder_sizing,
    derms_id,
    mgcc_id,
    pdc_id,
)

__all__ = [
    # components
    "NodeType",
    "NODE_TIER",
    "Node",
    "LinkType",
    "Link",
    # graph
    "Network",
    # builder
    "build_networked_microgrid",
    "feeder_sizing",
    "derms_id",
    "mgcc_id",
    "pdc_id",
]
