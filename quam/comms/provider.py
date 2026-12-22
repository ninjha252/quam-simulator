"""Analytic comms provider for QuAM v2.

``AnalyticCommsProvider`` is the communication federate. It builds a
microgrid comms topology from the scenario, then each step computes per-link
QoS (latency, loss) and a per-node ``control_quality`` in [0, 1], writing them
into ``world.comms``.

Faithful-but-distilled port of v1's comms/control coupling:

  * Latency/loss come from the analytic per-link model in :mod:`quam.comms.network`
    (distilled from v1's SimPy ``NetworkSim``; see that module's docstring).
  * ``control_quality`` reproduces v1's
    ``quam_microgrid/quam/network_metrics.py:NetworkActivityTracker`` formula
    ``cq = clamp01(on_time_ratio - control_drop_penalty * drop_ratio)``. v1 got
    ``on_time_ratio`` / ``drop_ratio`` empirically from delivered control messages;
    here we derive them analytically from the controller->node path: a path is
    "on time" iff its expected end-to-end latency (including any QBER-induced key
    wait) is within the control deadline, and the path drop probability is the
    union of per-hop Bernoulli losses.
  * **Quantum coupling**: if ``world.quantum.link_qber[link]`` is present, higher
    QBER on a node's *securing* link inflates expected latency (key-agreement
    wait grows with QBER, as in v1 where high QBER starves the key pool and
    causes ``DROPPED_NO_KEYS`` / late delivery) and adds a direct loss term —
    both push ``control_quality`` down for that node.
"""
from __future__ import annotations

import random
from typing import Dict, List, Optional

from ..core.interfaces import CommsProvider, WorldState
from .network import Topology, build_mgcc_topology, link_key


def hardware_baseline_qber(params: Optional[dict] = None, distance_km: float = 10.0) -> float:
    """Healthy-link QBER of the resolved QKD hardware preset (0.01 when it has no e_detector).

    ``params`` is a scenario params dict (its ``quantum_hardware`` choice and overrides are
    honoured); otherwise the ``QUAM_QKD_HARDWARE`` default applies.
    """
    from ..quantum.analytic import QKDLinkParameters, resolve_hardware
    hw = resolve_hardware((params or {}).get("quantum_hardware"), params)
    if hw.e_detector is None:
        return 0.01
    return QKDLinkParameters.from_hardware(hw, float(distance_km)).effective_qber(hw.e_detector)


class AnalyticCommsProvider(CommsProvider):
    """Pure-Python comms federate writing latency/loss/control-quality."""

    name = "comms"

    def __init__(self) -> None:
        self.rng: random.Random = random.Random()
        self.topology: Optional[Topology] = None
        self.coordination: str = "consensus"

        # Control timeliness parameters (ported from v1 MicrogridParams).
        self.control_deadline_ms: float = 500.0     # control_on_time_deadline_ms
        self.control_drop_penalty: float = 0.5      # control_drop_penalty
        self.reference_msg_bytes: float = 256.0     # nominal control-msg size

        # Quantum-coupling tuning: how strongly QBER degrades a securing link.
        # baseline_qber is the QBER at/below which there is no key-wait penalty.
        self.baseline_qber: float = hardware_baseline_qber()   # 0.01 under ideal
        # ms of key-agreement wait added per unit of (qber - baseline) above 0.
        self.key_wait_ms_per_qber: float = 8000.0
        # additive path-loss contribution per unit excess QBER.
        self.qber_loss_gain: float = 4.0

    # ------------------------------------------------------------------
    def setup(self, scenario, rng: random.Random) -> None:
        self.rng = rng
        self.coordination = str(getattr(scenario, "coordination", "consensus"))
        n = int(getattr(scenario, "n_microgrids", 3))
        self.topology = build_mgcc_topology(n, self.coordination, rng)

        # Allow scenario.params to override control-coupling knobs.
        params = dict(getattr(scenario, "params", {}) or {})
        self.control_deadline_ms = float(params.get("control_on_time_deadline_ms", self.control_deadline_ms))
        self.control_drop_penalty = float(params.get("control_drop_penalty", self.control_drop_penalty))
        self.reference_msg_bytes = float(params.get("control_msg_bytes", self.reference_msg_bytes))
        _d = params.get("quantum_link_distance_km", 10.0)
        _d = float(_d) if isinstance(_d, (int, float)) else 10.0
        self.baseline_qber = float(params.get("baseline_qber", hardware_baseline_qber(params, _d)))
        self.key_wait_ms_per_qber = float(params.get("key_wait_ms_per_qber", self.key_wait_ms_per_qber))
        self.qber_loss_gain = float(params.get("qber_loss_gain", self.qber_loss_gain))

    # ------------------------------------------------------------------
    def step(self, world: WorldState) -> None:
        topo = self.topology
        if topo is None:
            return

        qber_map: Dict[str, float] = dict(getattr(world.quantum, "link_qber", {}) or {})

        # 1) Per-link latency (ms) and loss, including any quantum key-wait term.
        link_latency: Dict[str, float] = {}
        link_loss: Dict[str, float] = {}
        for u, v in topo.edges:
            ek = link_key(u, v)
            lp = topo.link_params[ek]
            base_lat = lp.expected_latency_ms(self.reference_msg_bytes)
            key_wait = self._key_wait_ms(qber_map.get(ek, 0.0))
            link_latency[ek] = base_lat + key_wait
            link_loss[ek] = self._link_total_loss(lp.loss_prob, qber_map.get(ek, 0.0))

        # 2) Per-node control quality from the controller->node path.
        control_quality: Dict[str, float] = {}
        for node in topo.nodes:
            control_quality[node] = self._node_control_quality(
                node, topo, link_latency, link_loss
            )

        # 3) Write the comms slice of the world state.
        world.comms.link_latency_ms.update(link_latency)
        world.comms.link_loss.update(link_loss)
        world.comms.control_quality.update(control_quality)

    # ------------------------------------------------------------------
    # Quantum coupling helpers
    # ------------------------------------------------------------------
    def _key_wait_ms(self, qber: float) -> float:
        """Extra latency from key agreement; grows with QBER above baseline.

        Reflects v1: a healthy link (qber ~ baseline) waits ~0 for keys; as QBER
        rises the key pool drains and messages wait (or drop), so we add a wait
        proportional to the QBER excess.
        """
        excess = max(0.0, float(qber) - self.baseline_qber)
        return self.key_wait_ms_per_qber * excess

    def _link_total_loss(self, base_loss: float, qber: float) -> float:
        """Combine intrinsic link loss with a QBER-driven drop term, clamped <1."""
        excess = max(0.0, float(qber) - self.baseline_qber)
        qber_loss = min(0.95, self.qber_loss_gain * excess)
        # Union of two independent loss sources.
        combined = 1.0 - (1.0 - min(0.95, base_loss)) * (1.0 - qber_loss)
        return float(max(0.0, min(0.999, combined)))

    # ------------------------------------------------------------------
    # Control quality
    # ------------------------------------------------------------------
    def _securing_controllers(self, node: str, topo: Topology) -> List[str]:
        """Controllers whose path to ``node`` defines its delivered control.

        Centralized: the single MGCC (``mg0``). Decentralized/consensus: the
        node's direct neighbours (its peer controllers); a self-controlling node
        with no securing peer is treated as locally healthy.
        """
        controllers = [c for c in topo.controllers if c != node]
        if not controllers:
            return []
        if self.coordination == "centralized":
            return controllers[:1]
        # peer modes: nearest neighbours are the relevant securing links
        neigh = [n for n in topo.neighbors(node) if n in topo.controllers]
        return neigh or controllers

    def _node_control_quality(
        self,
        node: str,
        topo: Topology,
        link_latency: Dict[str, float],
        link_loss: Dict[str, float],
    ) -> float:
        """Analytic analogue of v1's NetworkActivityTracker control quality.

        For each securing controller we evaluate the shortest path to ``node``:
        on-time iff expected path latency <= deadline; drop probability is the
        union of per-hop losses. We aggregate across controllers into
        ``on_time_ratio`` and ``drop_ratio`` then apply v1's penalty formula.
        """
        controllers = self._securing_controllers(node, topo)
        if not controllers:
            return 1.0  # self-controlled with no external dependency -> healthy

        on_time_hits = 0.0
        drop_accum = 0.0
        counted = 0
        for ctrl in controllers:
            path = _shortest_path(topo, ctrl, node)
            if not path or len(path) < 2:
                continue
            counted += 1
            lat_ms = 0.0
            survive = 1.0
            for a, b in zip(path[:-1], path[1:]):
                ek = link_key(a, b)
                lat_ms += link_latency.get(ek, 0.0)
                survive *= (1.0 - link_loss.get(ek, 0.0))
            path_drop = 1.0 - survive
            drop_accum += path_drop
            if lat_ms <= self.control_deadline_ms:
                # weight on-time credit by the probability the path survives
                on_time_hits += survive

        if counted == 0:
            return 1.0

        on_time_ratio = on_time_hits / counted
        drop_ratio = drop_accum / counted

        # v1 formula: cq = clamp01(on_time_ratio - control_drop_penalty * drop_ratio)
        cq = on_time_ratio - self.control_drop_penalty * drop_ratio
        return float(max(0.0, min(1.0, cq)))


def _shortest_path(topo: Topology, src: str, dst: str) -> List[str]:
    """BFS shortest path src->dst as a node list (empty if disconnected)."""
    if src == dst:
        return [src]
    adj: Dict[str, List[str]] = {n: [] for n in topo.nodes}
    for u, v in topo.edges:
        adj.setdefault(u, []).append(v)
        adj.setdefault(v, []).append(u)
    prev: Dict[str, Optional[str]] = {src: None}
    frontier = [src]
    while frontier:
        nxt: List[str] = []
        for n in frontier:
            for m in adj.get(n, []):
                if m not in prev:
                    prev[m] = n
                    if m == dst:
                        # reconstruct
                        path = [dst]
                        cur: Optional[str] = dst
                        while prev[cur] is not None:
                            cur = prev[cur]
                            path.append(cur)
                        return list(reversed(path))
                    nxt.append(m)
        frontier = nxt
    return []


__all__ = ["AnalyticCommsProvider"]
