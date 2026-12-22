"""The composable :class:`Network` graph for QuAM v2.

A ``Network`` holds typed :class:`~quam.net.components.Node` vertices and
undirected :class:`~quam.net.components.Link` edges and offers the graph
operations the co-simulation needs: neighbour lookup, shortest paths (BFS by hop
count or Dijkstra by latency), per-microgrid subgraph extraction, (de)serialise
to JSON / dict (always) and YAML (optional, guarded import), and a human-readable
/ Graphviz ``describe``.

Design points (per ``NETWORK_ARCHITECTURE.md`` §5):

* **No third-party dependency.** Adjacency is a plain dict; BFS/Dijkstra are
  hand-rolled (``heapq`` from the stdlib). This deliberately does *not* use
  NetworkX, matching the zero-dep constraint of the rest of ``quam/net``.
* **Undirected links, canonical keys.** A link between ``a`` and ``b`` is stored
  once under :meth:`Link.key` (endpoints sorted) so lookups are order-independent
  — the analogue of ``quam.comms.network.link_key`` for arbitrary string ids.
* **JSON like ``starlight.json``.** :meth:`to_json` / :meth:`from_json` emit a
  ``{"nodes": [...], "links": [...]}`` document, the SeQUeNCe-style topology file
  the architecture doc calls for.
"""
from __future__ import annotations

import heapq
import json
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .components import Link, Node, NodeType


class Network:
    """An undirected graph of typed microgrid-network components.

    Nodes are keyed by their ``id``; links by their canonical undirected key. An
    adjacency index ``{node_id: {neighbor_id: link_key}}`` is maintained
    incrementally so :meth:`neighbors` and the path searches are cheap.
    """

    def __init__(self, name: str = "network") -> None:
        self.name = name
        self._nodes: Dict[str, Node] = {}
        self._links: Dict[str, Link] = {}
        # adjacency: node_id -> {neighbor_id -> link_key}
        self._adj: Dict[str, Dict[str, str]] = {}

    # -- construction -------------------------------------------------------

    def add_node(self, node: Node) -> Node:
        """Add a node. Raises ``ValueError`` on a duplicate id."""
        if node.id in self._nodes:
            raise ValueError(f"duplicate node id: {node.id!r}")
        self._nodes[node.id] = node
        self._adj.setdefault(node.id, {})
        return node

    def add_link(self, link: Link) -> Link:
        """Add an undirected link. Both endpoints must already exist.

        Raises ``ValueError`` for an unknown endpoint, a self-loop, or a
        duplicate edge (same canonical key).
        """
        if link.a not in self._nodes:
            raise ValueError(f"link endpoint not in network: {link.a!r}")
        if link.b not in self._nodes:
            raise ValueError(f"link endpoint not in network: {link.b!r}")
        if link.a == link.b:
            raise ValueError(f"self-loop not allowed on {link.a!r}")
        k = link.key()
        if k in self._links:
            raise ValueError(f"duplicate link: {k}")
        self._links[k] = link
        self._adj[link.a][link.b] = k
        self._adj[link.b][link.a] = k
        return link

    # -- accessors ----------------------------------------------------------

    @property
    def nodes(self) -> List[Node]:
        """All nodes (insertion order)."""
        return list(self._nodes.values())

    @property
    def links(self) -> List[Link]:
        """All links (insertion order)."""
        return list(self._links.values())

    def node(self, node_id: str) -> Node:
        """Fetch a node by id (raises ``KeyError`` if absent)."""
        return self._nodes[node_id]

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def link(self, a: str, b: str) -> Optional[Link]:
        """Fetch the undirected link between ``a`` and ``b`` (or ``None``)."""
        k = self._adj.get(a, {}).get(b)
        return self._links.get(k) if k is not None else None

    def nodes_of_type(self, node_type: NodeType) -> List[Node]:
        """All nodes with the given role."""
        return [n for n in self._nodes.values() if n.node_type == node_type]

    def nodes_in_microgrid(self, microgrid_id: str) -> List[Node]:
        """All nodes owned by ``microgrid_id``."""
        return [n for n in self._nodes.values() if n.microgrid_id == microgrid_id]

    @property
    def microgrid_ids(self) -> List[str]:
        """Sorted distinct microgrid ids present (excludes ``None``)."""
        seen = {n.microgrid_id for n in self._nodes.values() if n.microgrid_id is not None}
        return sorted(seen)

    def __len__(self) -> int:
        return len(self._nodes)

    def __contains__(self, node_id: object) -> bool:
        return node_id in self._nodes

    # -- graph queries ------------------------------------------------------

    def neighbors(self, node_id: str) -> List[str]:
        """Ids of nodes directly linked to ``node_id`` (sorted, deterministic)."""
        if node_id not in self._nodes:
            raise KeyError(node_id)
        return sorted(self._adj.get(node_id, {}).keys())

    def degree(self, node_id: str) -> int:
        return len(self._adj.get(node_id, {}))

    def shortest_path(
        self,
        src: str,
        dst: str,
        *,
        weight: Optional[str] = None,
    ) -> Optional[List[str]]:
        """Shortest path ``src``->``dst`` as a list of node ids, or ``None``.

        ``weight=None`` (default) minimises **hop count** via BFS. Passing a
        numeric :class:`Link` attribute name (e.g. ``"latency_ms"``) minimises
        the summed edge weight via Dijkstra — useful for latency-aware routing.
        Returns ``[src]`` when ``src == dst`` and ``None`` if disconnected.
        """
        if src not in self._nodes:
            raise KeyError(src)
        if dst not in self._nodes:
            raise KeyError(dst)
        if src == dst:
            return [src]
        if weight is None:
            return self._bfs_path(src, dst)
        return self._dijkstra_path(src, dst, weight)

    def _bfs_path(self, src: str, dst: str) -> Optional[List[str]]:
        prev: Dict[str, str] = {src: src}
        frontier: List[str] = [src]
        while frontier:
            nxt: List[str] = []
            for n in frontier:
                for m in sorted(self._adj.get(n, {}).keys()):
                    if m in prev:
                        continue
                    prev[m] = n
                    if m == dst:
                        return _reconstruct(prev, src, dst)
                    nxt.append(m)
            frontier = nxt
        return None

    def _dijkstra_path(self, src: str, dst: str, weight: str) -> Optional[List[str]]:
        dist: Dict[str, float] = {src: 0.0}
        prev: Dict[str, str] = {src: src}
        # (cost, node) — ``node`` (a str) breaks cost ties deterministically.
        pq: List[Tuple[float, str]] = [(0.0, src)]
        done: set = set()
        while pq:
            d, n = heapq.heappop(pq)
            if n in done:
                continue
            done.add(n)
            if n == dst:
                return _reconstruct(prev, src, dst)
            for m, lk in self._adj.get(n, {}).items():
                if m in done:
                    continue
                w = float(getattr(self._links[lk], weight))
                if w < 0:
                    raise ValueError(f"negative link {weight} on {lk}: {w}")
                nd = d + w
                if m not in dist or nd < dist[m]:
                    dist[m] = nd
                    prev[m] = n
                    heapq.heappush(pq, (nd, m))
        return None

    def path_latency_ms(self, path: List[str]) -> float:
        """Sum of ``latency_ms`` over the links of a node-id path."""
        total = 0.0
        for u, v in zip(path, path[1:]):
            lk = self.link(u, v)
            if lk is None:
                raise ValueError(f"no link between {u!r} and {v!r} on path")
            total += float(lk.latency_ms)
        return total

    # -- subgraphs ----------------------------------------------------------

    def subgraph(self, node_ids: Iterable[str]) -> "Network":
        """Node-induced subgraph over ``node_ids`` (links with both ends kept)."""
        keep = {nid for nid in node_ids if nid in self._nodes}
        sub = Network(name=f"{self.name}.sub")
        for nid in keep:
            sub.add_node(self._nodes[nid])
        for lk in self._links.values():
            if lk.a in keep and lk.b in keep:
                sub.add_link(lk)
        return sub

    def microgrid_subgraph(self, microgrid_id: str) -> "Network":
        """Per-microgrid subgraph: the nodes owned by ``microgrid_id``.

        Includes internal edges among those nodes; the up-links to the peer/
        coordination layer (whose far end lives in another microgrid or the
        DERMS) are dropped, since only both-endpoints-inside edges are kept.
        """
        ids = [n.id for n in self.nodes_in_microgrid(microgrid_id)]
        sub = self.subgraph(ids)
        sub.name = f"{self.name}.{microgrid_id}"
        return sub

    # -- (de)serialisation --------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """SeQUeNCe-style topology document ``{name, nodes[], links[]}``."""
        return {
            "name": self.name,
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "links": [l.to_dict() for l in self._links.values()],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Network":
        """Rebuild a network from :meth:`to_dict` output."""
        net = cls(name=d.get("name", "network"))
        for nd in d.get("nodes", []):
            net.add_node(Node.from_dict(nd))
        for ld in d.get("links", []):
            net.add_link(Link.from_dict(ld))
        return net

    def to_json(self, *, indent: Optional[int] = 2) -> str:
        """Serialise to a JSON string (always available — stdlib ``json``)."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    @classmethod
    def from_json(cls, text: str) -> "Network":
        """Parse a network from a JSON string."""
        return cls.from_dict(json.loads(text))

    def save_json(self, path: str, *, indent: Optional[int] = 2) -> None:
        """Write the JSON topology document to ``path``."""
        with open(path, "w") as fh:
            fh.write(self.to_json(indent=indent))

    @classmethod
    def load_json(cls, path: str) -> "Network":
        """Read a JSON topology document from ``path``."""
        with open(path, "r") as fh:
            return cls.from_json(fh.read())

    def to_yaml(self, path: Optional[str] = None) -> str:
        """Serialise to YAML; write to ``path`` if given. Returns the YAML text.

        YAML is an **optional** capability: ``import yaml`` is guarded and raises
        a clear ``RuntimeError`` if PyYAML is absent. JSON (:meth:`to_json`)
        always works and carries the same document, so nothing depends on YAML.
        """
        yaml = _require_yaml()
        text = yaml.safe_dump(self.to_dict(), sort_keys=False, default_flow_style=False)
        if path is not None:
            with open(path, "w") as fh:
                fh.write(text)
        return text

    @classmethod
    def from_yaml(cls, source: str) -> "Network":
        """Parse a network from YAML given as a **path** or a YAML **string**.

        If ``source`` names an existing file it is read; otherwise it is parsed
        as inline YAML text. Requires PyYAML (guarded import).
        """
        yaml = _require_yaml()
        text = source
        try:
            import os

            if os.path.exists(source):
                with open(source, "r") as fh:
                    text = fh.read()
        except (OSError, ValueError):
            # ``source`` was not a usable path (e.g. embedded newlines) -> treat
            # it as inline YAML text.
            text = source
        return cls.from_dict(yaml.safe_load(text) or {})

    # -- description --------------------------------------------------------

    def describe(self, *, fmt: str = "text") -> str:
        """Human-readable (``fmt="text"``) or Graphviz (``fmt="dot"``) summary."""
        if fmt == "dot":
            return self._describe_dot()
        if fmt == "text":
            return self._describe_text()
        raise ValueError(f"unknown describe fmt: {fmt!r} (use 'text' or 'dot')")

    def _describe_text(self) -> str:
        lines: List[str] = []
        lines.append(f"Network {self.name!r}: {len(self._nodes)} nodes, {len(self._links)} links")

        # node counts by type
        by_type: Dict[str, int] = {}
        for n in self._nodes.values():
            by_type[n.node_type.value] = by_type.get(n.node_type.value, 0) + 1
        lines.append("  nodes by type: " + ", ".join(
            f"{k}={by_type[k]}" for k in sorted(by_type)
        ))

        # link counts by type
        by_lt: Dict[str, int] = {}
        for l in self._links.values():
            by_lt[l.link_type.value] = by_lt.get(l.link_type.value, 0) + 1
        lines.append("  links by type: " + ", ".join(
            f"{k}={by_lt[k]}" for k in sorted(by_lt)
        ))

        mgs = self.microgrid_ids
        lines.append(f"  microgrids: {len(mgs)} ({', '.join(mgs) if mgs else '-'})")

        lines.append("  edges:")
        for l in self._links.values():
            u, v = l.endpoints()
            proto = ",".join(l.protocols_supported) if l.protocols_supported else "-"
            lines.append(
                f"    {u} <-> {v}  [{l.link_type.value}] "
                f"lat={l.latency_ms:g}ms bw={l.bandwidth_bps:g}bps "
                f"loss={l.loss:g} proto={proto}"
            )
        return "\n".join(lines)

    def _describe_dot(self) -> str:
        lines: List[str] = [f'graph "{self.name}" {{', "  rankdir=TB;"]
        for n in self._nodes.values():
            label = f"{n.id}\\n({n.node_type.value})"
            lines.append(f'  "{n.id}" [label="{label}"];')
        for l in self._links.values():
            u, v = l.endpoints()
            lines.append(
                f'  "{u}" -- "{v}" [label="{l.link_type.value} {l.latency_ms:g}ms"];'
            )
        lines.append("}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _reconstruct(prev: Dict[str, str], src: str, dst: str) -> List[str]:
    """Walk ``prev`` back from ``dst`` to ``src`` and return the forward path."""
    path = [dst]
    cur = dst
    while cur != src:
        cur = prev[cur]
        path.append(cur)
    path.reverse()
    return path


def _require_yaml():
    """Import PyYAML lazily; raise a clear error if it is not installed.

    YAML support is optional across ``quam`` (see ``ScenarioConfig.from_yaml``);
    JSON is the always-available serialisation. Guarding here keeps ``quam.net``
    importable and its JSON path usable with zero third-party dependencies.
    """
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover - exercised only without PyYAML
        raise RuntimeError(
            "PyYAML is not installed; YAML (de)serialisation is optional. "
            "Use to_json()/from_json() (always available) or `pip install pyyaml`."
        ) from exc
    return yaml


__all__ = ["Network"]
