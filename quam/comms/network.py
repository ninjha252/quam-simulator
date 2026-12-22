"""Analytic topology + per-link latency/loss model for QuAM v2 comms.

Ported (and distilled) from v1 ``quam_microgrid/quam/network.py``. v1 ran a
discrete-event SimPy simulation: messages traversed a NetworkX graph hop-by-hop,
each hop drawing jitter, serialization and probabilistic loss against a
``simpy.Resource`` queue. For the v2 *analytic* comms backend we do not run a
DES; instead we distill that same per-link physics into closed-form per-step
quantities:

  * **expected latency** of a link  = base_latency + E[jitter] + serialization,
    where E[jitter] = jitter_ms / 2 (uniform 0..jitter, exactly as the SimPy
    ``rng.randint(0, jitter_ms)`` draw averages out).
  * **link loss**                  = the per-hop Bernoulli ``loss_prob``.

This keeps zero new dependencies (no simpy, no networkx) and is deterministic
per step while remaining faithful to v1's link parameterisation
(``LinkParams``, the backbone/feeder/lateral/tie tiers, and the tie-line model).

Topologies supported (per the task): ``star`` / ``mesh`` / ``ring`` over the
microgrid nodes ``mg0..mg{n-1}``, plus a multi-MGCC neighbour graph. Inter-node
links are keyed ``"mg{i}-mg{j}"`` with ``i < j`` (canonical, undirected).
"""
from __future__ import annotations

import random
from dataclasses import dataclass, replace
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Link model (ported from v1 LinkParams; queue_capacity kept for fidelity but
# unused in the analytic backend since there is no DES queue).
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LinkParams:
    """Parameters for a single undirected link.

    ``bandwidth_bytes_per_s`` yields a serialization delay
    ``size_bytes / bandwidth_bytes_per_s`` for a reference message size.
    """

    base_latency_ms: float = 15.0
    jitter_ms: float = 8.0
    bandwidth_bytes_per_s: float = 80_000.0
    loss_prob: float = 0.001
    queue_capacity: int = 1  # retained from v1 for fidelity; not used analytically

    def expected_latency_ms(self, size_bytes: float) -> float:
        """Closed-form expected one-hop latency for a message of ``size_bytes``.

        base + E[uniform jitter 0..jitter] + serialization. This is exactly the
        per-hop delay v1 applied in ``_tx_over_link`` (``base + randint(0,jitter)``
        plus ``size/bandwidth``), with the jitter expectation taken analytically.
        """
        serialization_ms = (float(size_bytes) / max(1.0, self.bandwidth_bytes_per_s)) * 1000.0
        return float(self.base_latency_ms) + 0.5 * float(self.jitter_ms) + serialization_ms


# v1 infrastructure tiers (quam_microgrid/quam/network.py:get_link_params_for_type).
LINK_TIERS: Dict[str, LinkParams] = {
    "backbone": LinkParams(5.0, 2.0, 1_000_000.0, 0.0001, 10),
    "feeder": LinkParams(15.0, 5.0, 100_000.0, 0.001, 5),
    "lateral": LinkParams(25.0, 10.0, 50_000.0, 0.005, 2),
    "tie": LinkParams(40.0, 15.0, 20_000.0, 0.01, 3),
}

# v1 tie-line parameters (quam_microgrid/quam/network.py:TIELINE_PARAMS), used to
# parameterise the longer-haul inter-MGCC links in the multi-MGCC graph.
TIELINE_PARAMS = LinkParams(
    base_latency_ms=50.0,
    jitter_ms=20.0,
    bandwidth_bytes_per_s=40_000.0,
    loss_prob=0.005,
    queue_capacity=1,
)


def link_key(a: str, b: str) -> str:
    """Canonical undirected link key ``"mg{i}-mg{j}"`` with the lower node first.

    Sorting is done on the trailing integer index so ``mg10`` sorts after ``mg2``
    (numeric, not lexicographic), keeping keys stable for arbitrary node counts.
    """
    ia, ib = _node_index(a), _node_index(b)
    if (ia, a) <= (ib, b):
        return f"{a}-{b}"
    return f"{b}-{a}"


def _node_index(node: str) -> int:
    """Extract the integer index from a node named ``mg{i}``; -1 if unparseable."""
    if node.startswith("mg"):
        try:
            return int(node[2:])
        except ValueError:
            return -1
    return -1


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------

@dataclass
class Topology:
    """An undirected microgrid comms topology with per-link parameters.

    Attributes
    ----------
    nodes:
        Ordered node names ``["mg0", "mg1", ...]``.
    edges:
        Undirected edges as ``(u, v)`` tuples (canonical, ``u`` before ``v``).
    link_params:
        Per-link parameters keyed by :func:`link_key`.
    controllers:
        Nodes acting as MGCC / controllers for the chosen coordination mode.
    """

    nodes: List[str]
    edges: List[Tuple[str, str]]
    link_params: Dict[str, LinkParams]
    controllers: List[str]

    def neighbors(self, node: str) -> List[str]:
        out: List[str] = []
        for u, v in self.edges:
            if u == node:
                out.append(v)
            elif v == node:
                out.append(u)
        return out

    def hop_count(self, src: str, dst: str) -> int:
        """Shortest-path hop count via BFS (analytic stand-in for v1 routing)."""
        if src == dst:
            return 0
        adj: Dict[str, List[str]] = {n: [] for n in self.nodes}
        for u, v in self.edges:
            adj.setdefault(u, []).append(v)
            adj.setdefault(v, []).append(u)
        seen = {src}
        frontier = [src]
        depth = 0
        while frontier:
            depth += 1
            nxt: List[str] = []
            for n in frontier:
                for m in adj.get(n, []):
                    if m == dst:
                        return depth
                    if m not in seen:
                        seen.add(m)
                        nxt.append(m)
            frontier = nxt
        return -1  # disconnected


def _node_names(n: int) -> List[str]:
    return [f"mg{i}" for i in range(max(0, n))]


def build_topology(
    shape: str,
    n_microgrids: int,
    rng: random.Random,
    *,
    tier: str = "feeder",
) -> Topology:
    """Build a ``star`` | ``mesh`` | ``ring`` topology over ``mg0..mg{n-1}``.

    Ported from v1 ``build_topology``: star hubs at ``mg0``; ring closes the
    cycle; mesh is a ring plus ~n/2 random chords. Edge parameters follow the
    requested infrastructure ``tier`` with a small deterministic per-edge jitter
    drawn from ``rng`` (v1 randomised base/jitter/bandwidth slightly in
    ``build_links``).
    """
    shape = shape.lower()
    nodes = _node_names(n_microgrids)
    edges: List[Tuple[str, str]] = []

    if len(nodes) == 0:
        return Topology([], [], {}, [])
    if len(nodes) == 1:
        return Topology(nodes, [], {}, [nodes[0]])

    if shape == "star":
        hub = nodes[0]
        edges = [(hub, n) for n in nodes[1:]]
    elif shape == "ring":
        edges = [
            tuple(sorted((nodes[i], nodes[(i + 1) % len(nodes)]), key=_node_index))
            for i in range(len(nodes))
        ]
        # Drop the degenerate 2-node duplicate edge.
        edges = list(dict.fromkeys(edges))
    elif shape == "mesh":
        ring = [
            tuple(sorted((nodes[i], nodes[(i + 1) % len(nodes)]), key=_node_index))
            for i in range(len(nodes))
        ]
        edges = list(dict.fromkeys(ring))
        extra = max(1, len(nodes) // 2)
        candidates = [
            (nodes[i], nodes[j])
            for i in range(len(nodes))
            for j in range(i + 2, len(nodes))
        ]
        rng.shuffle(candidates)
        existing = set(edges)
        added = 0
        for u, v in candidates:
            if added >= extra:
                break
            ek = tuple(sorted((u, v), key=_node_index))
            if ek not in existing:
                edges.append(ek)
                existing.add(ek)
                added += 1
    else:
        raise ValueError(f"unknown topology shape: {shape!r} (use star|mesh|ring)")

    link_params = _build_link_params(edges, rng, tier=tier)
    return Topology(nodes=nodes, edges=edges, link_params=link_params, controllers=[nodes[0]])


def build_mgcc_topology(
    n_microgrids: int,
    coordination: str,
    rng: random.Random,
) -> Topology:
    """Build a multi-MGCC neighbour graph sized for ``coordination`` mode.

    Coordination modes (mapped from v1's controller model):
      * ``centralized``  — ``mg0`` is the single MGCC; star to every other node
        (v1 ``CTRL0`` connected to all managed nodes). Spoke links use the
        ``feeder`` tier.
      * ``decentralized``— every node is its own controller; a ring neighbour
        graph connects adjacent MGCCs over longer-haul ``tie`` links so no node
        depends on a central hub.
      * ``consensus``    — every node is a controller and the neighbour graph is
        a ring **plus** chords (mesh), giving redundant peer paths for agreement
        rounds; peer links use the ``tie`` tier.
    """
    coordination = coordination.lower()
    nodes = _node_names(n_microgrids)
    if len(nodes) <= 1:
        return Topology(nodes, [], {}, list(nodes))

    if coordination == "centralized":
        topo = build_topology("star", n_microgrids, rng, tier="feeder")
        topo.controllers = [nodes[0]]
        return topo

    if coordination == "decentralized":
        topo = build_topology("ring", n_microgrids, rng, tier="tie")
        topo.controllers = list(nodes)  # every node controls itself
        return topo

    if coordination == "consensus":
        topo = build_topology("mesh", n_microgrids, rng, tier="tie")
        topo.controllers = list(nodes)  # all peers participate in agreement
        return topo

    raise ValueError(
        f"unknown coordination: {coordination!r} (use centralized|decentralized|consensus)"
    )


def _build_link_params(
    edges: List[Tuple[str, str]],
    rng: random.Random,
    *,
    tier: str,
) -> Dict[str, LinkParams]:
    """Assign per-edge LinkParams from a tier, with small deterministic jitter.

    Mirrors v1 ``build_links``: base latency +/- a couple ms, jitter +/- a couple
    ms, bandwidth scaled by 0.9..1.1, loss clamped to [0, 0.2].
    """
    base = LINK_TIERS.get(tier, LINK_TIERS["feeder"])
    out: Dict[str, LinkParams] = {}
    for u, v in edges:
        b = max(1.0, base.base_latency_ms + rng.uniform(-2.0, 2.0))
        j = max(0.0, base.jitter_ms + rng.uniform(-2.0, 2.0))
        bw = max(1.0, base.bandwidth_bytes_per_s * (0.9 + 0.2 * rng.random()))
        loss = min(0.2, max(0.0, base.loss_prob))
        out[link_key(u, v)] = replace(
            base,
            base_latency_ms=b,
            jitter_ms=j,
            bandwidth_bytes_per_s=bw,
            loss_prob=loss,
        )
    return out


__all__ = [
    "LinkParams",
    "LINK_TIERS",
    "TIELINE_PARAMS",
    "Topology",
    "link_key",
    "build_topology",
    "build_mgcc_topology",
]
