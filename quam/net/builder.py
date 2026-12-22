"""Topology builder — the standard 3-layer networked-microgrid graph.

``build_networked_microgrid(n_mgs, feeder, coordination)`` wires the exact
structure drawn in ``../../docs/NETWORK_ARCHITECTURE.md`` (§1 and
``networked_microgrid_map.svg``) as a :class:`quam.net.network.Network`:

* **Coordination (tertiary):** one ``DERMS`` node, linked to every ``MGCC`` over
  a DNP3 / IEEE 2030.5 link (seconds–minutes, a ``QUANTUM_CHANNEL`` since the
  DERMS<->MGCC control link is a QKD/QSDC surface — architecture §3).
* **Networked control (secondary):** one ``MGCC`` per microgrid, wired into an
  **inter-MGCC peer group** whose shape follows the ``coordination`` mode
  (``centralized`` star / ``decentralized`` ring / ``consensus`` mesh), matching
  ``quam.comms.build_mgcc_topology``. Inter-MGCC links are ``QUANTUM_CHANNEL``
  (QKD/QCKA consensus surface).
* **Inside each microgrid:** field & measurement + the power-facing controllers:
  ``PDC`` (aggregates ``PMU`` synchrophasors, streams C37.118 up to its MGCC),
  ``PMU`` (SV/C37.118), ``IED`` relays (GOOSE trips/interlocks), and per-DER
  ``DER_CTRL`` primary controllers. Latency classes come straight from
  architecture §2 (GOOSE ≤3 ms, SV sub-ms, C37.118 10–100 ms, MMS 100 ms–1 s).

Pure Python, deterministic, no dependencies. Per-microgrid device counts scale
with ``feeder`` (the IEEE test feeder anchor: ieee13 -> small, ieee34 -> medium,
ieee123 -> large) so a heavier feeder yields more DER controllers / IEDs / PMUs.
"""
from __future__ import annotations

from typing import Any, Dict, List

from .components import Link, LinkType, Node, NodeType
from .network import Network


# ---------------------------------------------------------------------------
# Latency / bandwidth / loss budgets per message class (architecture §2).
# latency_ms is the representative one-way budget for that class.
#
# each spec also declares a jitter tier + ``jitter_ms``, mirroring
# ``quam.comms.network.LINK_TIERS`` (backbone 2 / feeder 5 / lateral 10 / tie 15 ms).
# These land in ``Link.params`` via :func:`_mk_link` so the delivery QoS model
# (:mod:`quam.comms.qos`) reads a physically-consistent per-hop jitter magnitude.
# Substation-LAN links (GOOSE/SV) get the low ``backbone`` jitter so protection
# stays well inside its 3 ms / sub-ms budget; WAMS/control fiber gets ``feeder``;
# the longer-haul inter-MGCC and DERMS<->MGCC WAN links get ``tie``.
# NOTE: jitter is only *applied* when a scenario enables it (QosParams default is
# off), so populating these params does NOT change baseline delivery.
# ---------------------------------------------------------------------------

# medium, latency_ms, bandwidth_bps, loss, jitter tier + ms, protocols_supported
_GOOSE = dict(link_type=LinkType.ETHERNET, latency_ms=3.0, bandwidth_bps=100_000_000.0,
              loss=0.0001, params={"tier": "backbone", "jitter_ms": 2.0},
              protocols_supported=["GOOSE"])
_SV = dict(link_type=LinkType.ETHERNET, latency_ms=0.5, bandwidth_bps=100_000_000.0,
           loss=0.0001, params={"tier": "backbone", "jitter_ms": 2.0},
           protocols_supported=["SAMPLED_VALUES"])
_C37118 = dict(link_type=LinkType.FIBER, latency_ms=30.0, bandwidth_bps=10_000_000.0,
               loss=0.001, params={"tier": "feeder", "jitter_ms": 5.0},
               protocols_supported=["C37_118"])
_MMS = dict(link_type=LinkType.ETHERNET, latency_ms=500.0, bandwidth_bps=10_000_000.0,
            loss=0.001, params={"tier": "feeder", "jitter_ms": 5.0},
            protocols_supported=["MMS"])
# Inter-MGCC peer link — secondary consensus/setpoint exchange. Modelled as a
# QUANTUM_CHANNEL (QKD/QCKA surface). C37.118-class timing + MMS coordination.
_INTER_MGCC = dict(link_type=LinkType.QUANTUM_CHANNEL, latency_ms=50.0,
                   bandwidth_bps=1_000_000.0, loss=0.005, distance_km=10.0,
                   params={"tier": "tie", "jitter_ms": 15.0},
                   protocols_supported=["MMS", "C37_118", "QKD"])
# DERMS<->MGCC tertiary dispatch link (DNP3 / IEEE 2030.5). QUANTUM_CHANNEL
# (QKD/QSDC surface). Seconds-scale budget.
_DERMS_MGCC = dict(link_type=LinkType.QUANTUM_CHANNEL, latency_ms=1000.0,
                   bandwidth_bps=1_000_000.0, loss=0.005, distance_km=25.0,
                   params={"tier": "tie", "jitter_ms": 15.0},
                   protocols_supported=["DNP3", "IEEE_2030_5", "QKD"])

# Per-feeder device counts inside ONE microgrid: (n_der, n_ied, n_pmu).
# Larger IEEE feeders -> more field devices. Unknown feeders fall back to ieee13.
_FEEDER_SIZING: Dict[str, Dict[str, int]] = {
    "ieee13": {"n_der": 2, "n_ied": 2, "n_pmu": 2},
    "ieee34": {"n_der": 3, "n_ied": 3, "n_pmu": 2},
    "ieee123": {"n_der": 4, "n_ied": 4, "n_pmu": 3},
}


def feeder_sizing(feeder: str) -> Dict[str, int]:
    """Per-microgrid device counts for an IEEE feeder anchor (ieee13 fallback)."""
    return dict(_FEEDER_SIZING.get(str(feeder).lower(), _FEEDER_SIZING["ieee13"]))


# ---------------------------------------------------------------------------
# Node id helpers — dotted ``role.mg{i}[.k]`` convention.
# ---------------------------------------------------------------------------

def _derms_spec(command_authority: str) -> Dict[str, Any]:
    """The DERMS<->MGCC link spec for a command-authority mode (see the builder)."""
    mode = str(command_authority or "cluster").lower()
    if mode == "cluster":
        return _DERMS_MGCC
    if mode == "utility":
        spec = dict(_DERMS_MGCC)
        spec["latency_ms"] = _INTER_MGCC["latency_ms"]
        return spec
    raise ValueError(f"unknown command_authority {command_authority!r} (use cluster|utility)")


def derms_id() -> str:
    return "derms"


def mgcc_id(mg: str) -> str:
    return f"mgcc.{mg}"


def pdc_id(mg: str) -> str:
    return f"pdc.{mg}"


def _dev_id(role: str, mg: str, k: int) -> str:
    return f"{role}.{mg}.{k}"


# ---------------------------------------------------------------------------
# Peer-group edge shapes for the inter-MGCC layer (mirrors
# quam.comms.build_mgcc_topology: centralized star / decentralized ring /
# consensus mesh) but over MGCC node ids.
# ---------------------------------------------------------------------------

def _peer_edges(mgcc_ids: List[str], coordination: str) -> List[tuple]:
    coordination = str(coordination).lower()
    n = len(mgcc_ids)
    if n <= 1:
        return []

    if coordination == "centralized":
        hub = mgcc_ids[0]
        return [(hub, x) for x in mgcc_ids[1:]]

    # ring (used by decentralized and as the base of consensus/mesh)
    ring = [(mgcc_ids[i], mgcc_ids[(i + 1) % n]) for i in range(n)]
    if n == 2:  # avoid a duplicate parallel edge on a 2-cycle
        ring = ring[:1]

    if coordination == "decentralized":
        return ring

    if coordination == "consensus":
        edges = list(ring)
        seen = {frozenset(e) for e in edges}
        # add deterministic chords (i, i+2) for redundant peer paths
        extra = max(1, n // 2)
        added = 0
        for i in range(n):
            if added >= extra:
                break
            j = (i + 2) % n
            e = (mgcc_ids[i], mgcc_ids[j])
            fe = frozenset(e)
            if len(fe) == 2 and fe not in seen:
                edges.append(e)
                seen.add(fe)
                added += 1
        return edges

    raise ValueError(
        f"unknown coordination: {coordination!r} (use centralized|decentralized|consensus)"
    )


def _mk_link(a: str, b: str, spec: Dict[str, Any]) -> Link:
    """Build a Link from an endpoint pair and a budget spec dict.

    Copies the spec's ``params`` (jitter tier + ``jitter_ms``) into
    a **fresh** dict per link so links never share a mutable params mapping.
    ``bandwidth_bps`` is always set (needed by the delivery QoS utilization model);
    every spec above declares it.
    """
    return Link(
        a=a,
        b=b,
        link_type=spec["link_type"],
        latency_ms=float(spec.get("latency_ms", 0.0)),
        bandwidth_bps=float(spec.get("bandwidth_bps", 0.0)),
        loss=float(spec.get("loss", 0.0)),
        distance_km=float(spec.get("distance_km", 0.0)),
        protocols_supported=list(spec.get("protocols_supported", [])),
        params=dict(spec.get("params", {})),
    )


# ---------------------------------------------------------------------------
# The builder
# ---------------------------------------------------------------------------

def build_networked_microgrid(
    n_mgs: int = 3,
    feeder: str = "ieee13",
    coordination: str = "consensus",
    *,
    name: str = "networked_microgrid",
    command_authority: str = "cluster",
) -> Network:
    """Build the 3-layer networked-microgrid graph (architecture §1).

    Parameters
    ----------
    n_mgs:
        Number of microgrids (each gets one MGCC + one PDC + field devices).
    feeder:
        IEEE feeder anchor (``ieee13`` | ``ieee34`` | ``ieee123``) sizing the
        per-microgrid device counts. Unknown values fall back to ``ieee13``.
    coordination:
        Inter-MGCC peer-group shape (``centralized`` | ``decentralized`` |
        ``consensus``), matching ``ScenarioConfig.coordination`` and
        ``quam.comms.build_mgcc_topology``.

    command_authority:
        Who issues control commands (I5). ``"cluster"`` (default, today's model): a
        microgrid controller (mg0) commands the others, so the DERMS link keeps its
        slow tertiary-dispatch budget (1000 ms). ``"utility"``: the DERMS is the
        command authority, so the DERMS<->MGCC link carries time-critical commands and
        gets the same WAN latency as the inter-MGCC links (50 ms). The 1000 ms figure is
        the budget of the dispatch MESSAGE CLASS, not a property of the fibre; with it,
        every emergency command from the DERMS arrived stale.

    Returns
    -------
    Network
        A fully-wired :class:`~quam.net.network.Network`.
    """
    if n_mgs < 1:
        raise ValueError(f"n_mgs must be >= 1, got {n_mgs}")

    net = Network(name=name)
    sizing = feeder_sizing(feeder)
    n_der, n_ied, n_pmu = sizing["n_der"], sizing["n_ied"], sizing["n_pmu"]

    mgs = [f"mg{i}" for i in range(n_mgs)]

    # -- Layer 1: coordination (DERMS) --------------------------------------
    net.add_node(Node(
        id=derms_id(), node_type=NodeType.DERMS, microgrid_id=None,
        params={"role": "dispatch", "feeder": str(feeder), "coordination": str(coordination)},
    ))

    # -- Layer 2: one MGCC per microgrid + PDC ------------------------------
    mgcc_ids: List[str] = []
    for mg in mgs:
        mc = mgcc_id(mg)
        mgcc_ids.append(mc)
        net.add_node(Node(
            id=mc, node_type=NodeType.MGCC, microgrid_id=mg,
            params={"tier": "secondary"},
        ))
        # DERMS <-> MGCC tertiary dispatch link (DNP3 / IEEE 2030.5, QKD surface)
        net.add_link(_mk_link(derms_id(), mc, _derms_spec(command_authority)))

    # inter-MGCC peer group (shape by coordination) — QKD/QCKA surface
    for a, b in _peer_edges(mgcc_ids, coordination):
        net.add_link(_mk_link(a, b, _INTER_MGCC))

    # -- Layer 3: inside each microgrid -------------------------------------
    for mg in mgs:
        mc = mgcc_id(mg)

        # PDC: phasor data concentrator, streams C37.118 up to its MGCC (WAMS)
        pd = pdc_id(mg)
        net.add_node(Node(
            id=pd, node_type=NodeType.PDC, microgrid_id=mg,
            params={"tier": "secondary", "role": "wams_concentrator"},
        ))
        net.add_link(_mk_link(pd, mc, _C37118))  # PDC -> MGCC (C37.118)

        # PMUs: synchrophasor sources -> PDC (C37.118); SV to a local IED
        pmu_ids: List[str] = []
        for k in range(n_pmu):
            pm = _dev_id("pmu", mg, k)
            pmu_ids.append(pm)
            net.add_node(Node(
                id=pm, node_type=NodeType.PMU, microgrid_id=mg,
                params={"sample_rate_hz": 60, "time_source": "ptp_gps"},
            ))
            net.add_link(_mk_link(pm, pd, _C37118))  # PMU -> PDC

        # IEDs / relays: GOOSE peer trips + MMS up to MGCC
        ied_ids: List[str] = []
        for k in range(n_ied):
            ie = _dev_id("ied", mg, k)
            ied_ids.append(ie)
            net.add_node(Node(
                id=ie, node_type=NodeType.IED, microgrid_id=mg,
                params={"role": "protection"},
            ))
            net.add_link(_mk_link(ie, mc, _MMS))  # IED <-> MGCC (MMS)

        # GOOSE interlock ring among the IEDs (peer trips, <=3 ms)
        if len(ied_ids) >= 2:
            m = len(ied_ids)
            for k in range(m):
                a, b = ied_ids[k], ied_ids[(k + 1) % m]
                if m == 2 and k == 1:
                    break  # avoid duplicate parallel edge on a 2-cycle
                net.add_link(_mk_link(a, b, _GOOSE))

        # DER controllers: primary/droop. Each streams SV up to an IED (SV), is
        # protected by GOOSE from that IED, and receives secondary-control
        # setpoints directly from its MGCC over MMS.
        for k in range(n_der):
            dc = _dev_id("der_ctrl", mg, k)
            net.add_node(Node(
                id=dc, node_type=NodeType.DER_CTRL, microgrid_id=mg,
                params={"control": "droop", "der_kind": _DER_KINDS[k % len(_DER_KINDS)]},
            ))
            # attach to an IED (round-robin): SV sampled-values up to the relay,
            # which provides local measurement + protection for the DER.
            if ied_ids:
                host_ied = ied_ids[k % len(ied_ids)]
                net.add_link(_mk_link(dc, host_ied, _SV))
            # Direct MGCC -> DER MMS supervisory setpoint link (IEC 61850
            # client/server). This is the "Control setpoint MGCC->DER
            # MMS ~1 s" down-link: without it the only
            # MGCC<->DER path is through the protection LAN (mgcc -MMS- ied -SV-
            # der_ctrl). ADDITIVE — a new control link per DER; it introduces no
            # new node and no new topology shape. Existing scenarios never route
            # MGCC->DER traffic (C37.118 is PMU->PDC->MGCC, GOOSE is IED<->IED, SV
            # is DER->IED), so this shorter setpoint path cannot alter any path
            # they use — baseline routing/latency/comms_stats are unchanged.
            net.add_link(_mk_link(mc, dc, _MMS))  # MGCC -> DER_CTRL (MMS setpoints)

        # Also wire each PMU to a nearby IED via SV (sensor -> IED, sub-ms).
        for k, pm in enumerate(pmu_ids):
            if ied_ids:
                net.add_link(_mk_link(pm, ied_ids[k % len(ied_ids)], _SV))

    return net


# DER technology mix used to tag DER_CTRL nodes (matches architecture §1:
# PV / Wind / SMR / BESS).
_DER_KINDS = ["pv", "wind", "smr", "bess"]


__all__ = [
    "build_networked_microgrid",
    "feeder_sizing",
    "derms_id",
    "mgcc_id",
    "pdc_id",
]
