"""Standalone self-test for the composable network model.

Builds a 3-microgrid networked-microgrid graph with the topology builder and
asserts the topology exit checks:

  * node / link counts match the 3-layer structure for the default ``ieee13``
    sizing (and the counts are internally consistent across coordination modes);
  * a shortest path exists from the ``DERMS`` down to a ``DER_CTRL`` controller
    (coordination -> networked-control -> field), and it descends through the
    expected MGCC/IED hops;
  * the JSON round-trip is lossless (structure + byte-identical re-serialisation);
  * the per-microgrid subgraph isolates exactly one microgrid's nodes;
  * YAML round-trip is exercised **iff** PyYAML is installed (optional), else it
    is skipped cleanly — JSON is the always-available path.

Run:  cd quam_v2 && python3 -m quam.net._selftest
"""
from __future__ import annotations

from collections import Counter

from quam.net import (
    Network,
    NodeType,
    LinkType,
    build_networked_microgrid,
    feeder_sizing,
    derms_id,
)


def _expected_counts(n_mgs: int, feeder: str, coordination: str):
    """Analytic (node_count, link_count) for a built network — the ground truth.

    Per microgrid: 1 MGCC + 1 PDC + n_pmu PMU + n_ied IED + n_der DER_CTRL.
    Intra-MG links: PDC->MGCC (1) + PMU->PDC (n_pmu) + IED->MGCC (n_ied)
      + GOOSE IED ring (n_ied edges, but a 2-node ring is a single edge)
      + DER->IED SV (n_der) + PMU->IED SV (n_pmu)
      + MGCC->DER MMS setpoint links (n_der — secondary-control
        down-link in the builder; one direct control link per DER).
    Cross layer: DERMS->MGCC (n_mgs) + inter-MGCC peer edges (by coordination).
    """
    s = feeder_sizing(feeder)
    n_der, n_ied, n_pmu = s["n_der"], s["n_ied"], s["n_pmu"]

    nodes_per_mg = 1 + 1 + n_pmu + n_ied + n_der
    node_count = 1 + n_mgs * nodes_per_mg  # +1 DERMS

    goose_ring = 0 if n_ied < 2 else (1 if n_ied == 2 else n_ied)
    # + n_der (SV DER->IED) + n_pmu (SV PMU->IED) + n_der (MMS MGCC->DER setpoints).
    intra_per_mg = 1 + n_pmu + n_ied + goose_ring + n_der + n_pmu + n_der

    # inter-MGCC peer edges
    if n_mgs <= 1:
        peer = 0
    elif coordination == "centralized":
        peer = n_mgs - 1
    else:
        ring = 1 if n_mgs == 2 else n_mgs
        if coordination == "decentralized":
            peer = ring
        else:  # consensus: ring + deterministic (i, i+2) chords, dedup'd
            chords = 0
            extra = max(1, n_mgs // 2)
            seen = {frozenset((i, (i + 1) % n_mgs)) for i in range(n_mgs)}
            added = 0
            for i in range(n_mgs):
                if added >= extra:
                    break
                fe = frozenset((i, (i + 2) % n_mgs))
                if len(fe) == 2 and fe not in seen:
                    seen.add(fe)
                    chords += 1
                    added += 1
            peer = ring + chords

    link_count = n_mgs * intra_per_mg + n_mgs + peer  # +n_mgs DERMS->MGCC
    return node_count, link_count


def _check_topology(n_mgs: int, feeder: str, coordination: str) -> Network:
    net = build_networked_microgrid(n_mgs, feeder, coordination)

    exp_nodes, exp_links = _expected_counts(n_mgs, feeder, coordination)
    assert len(net.nodes) == exp_nodes, (
        coordination, "nodes", len(net.nodes), "!=", exp_nodes
    )
    assert len(net.links) == exp_links, (
        coordination, "links", len(net.links), "!=", exp_links
    )

    # exactly one DERMS, one MGCC + one PDC per microgrid
    by_type = Counter(n.node_type for n in net.nodes)
    assert by_type[NodeType.DERMS] == 1, by_type
    assert by_type[NodeType.MGCC] == n_mgs, by_type
    assert by_type[NodeType.PDC] == n_mgs, by_type

    # DERMS<->MGCC and inter-MGCC edges are QUANTUM_CHANNEL (QKD surfaces)
    lt = Counter(l.link_type for l in net.links)
    assert lt[LinkType.QUANTUM_CHANNEL] >= n_mgs, ("expected >= n_mgs quantum links", lt)

    print(
        f"[{coordination:13s}] nodes={len(net.nodes)} links={len(net.links)} "
        f"| by_type={ {k.value: v for k, v in sorted(by_type.items(), key=lambda kv: kv[0].value)} }"
    )
    return net


def main() -> None:
    n_mgs = 3
    feeder = "ieee13"

    # --- counts consistent across all coordination modes -----------------
    nets = {}
    for coord in ("centralized", "decentralized", "consensus"):
        nets[coord] = _check_topology(n_mgs, feeder, coord)

    net = nets["consensus"]

    # --- shortest path DERMS -> a DER controller -------------------------
    ders = net.nodes_of_type(NodeType.DER_CTRL)
    assert ders, "no DER_CTRL nodes were built"
    # pick a DER controller in the LAST microgrid (furthest from DERMS)
    target = sorted(n.id for n in ders if n.microgrid_id == f"mg{n_mgs - 1}")[0]

    path = net.shortest_path(derms_id(), target)
    assert path is not None, f"no path from {derms_id()} to {target}"
    assert path[0] == derms_id() and path[-1] == target, path
    # 2nd hop is always the microgrid's MGCC (its attachment to the coordination
    # layer). NOTE: the builder now wires a DIRECT MGCC->DER MMS
    # control link, so the *hop-count* shortest path is derms->mgcc->der_ctrl
    # (penultimate = MGCC). The field/protection descent through the IED is the
    # *latency-weighted* path, asserted on ``wpath`` below.
    assert net.node(path[1]).node_type == NodeType.MGCC, ("2nd hop not MGCC", path)
    hops = len(path) - 1
    lat = net.path_latency_ms(path)
    print(f"[path         ] derms -> {target}: {path}  ({hops} hops, {lat:g} ms budget)")

    # latency-weighted path is still valid end-to-end and descends through the
    # field layer: coordination -> secondary(MGCC) -> ... -> field(IED) -> DER_CTRL
    # (the low-latency WAMS/SV path, not the higher-latency direct MMS control link).
    wpath = net.shortest_path(derms_id(), target, weight="latency_ms")
    assert wpath is not None and wpath[0] == derms_id() and wpath[-1] == target, wpath
    assert net.node(wpath[1]).node_type == NodeType.MGCC, ("2nd hop not MGCC", wpath)
    assert net.node(wpath[-2]).node_type == NodeType.IED, ("penultimate hop not IED", wpath)

    # --- neighbours sanity ------------------------------------------------
    mgcc0 = net.node(path[1]).id
    assert derms_id() in net.neighbors(mgcc0), (mgcc0, net.neighbors(mgcc0))

    # --- per-microgrid subgraph ------------------------------------------
    sub = net.microgrid_subgraph("mg1")
    assert all(n.microgrid_id == "mg1" for n in sub.nodes), "subgraph leaked a node"
    s = feeder_sizing(feeder)
    exp_sub_nodes = 1 + 1 + s["n_pmu"] + s["n_ied"] + s["n_der"]
    assert len(sub.nodes) == exp_sub_nodes, ("subgraph node count", len(sub.nodes), exp_sub_nodes)
    print(f"[subgraph      ] mg1 -> {len(sub.nodes)} nodes, {len(sub.links)} internal links")

    # --- JSON round-trip is lossless -------------------------------------
    text = net.to_json()
    rt = Network.from_json(text)
    assert len(rt.nodes) == len(net.nodes), "json round-trip lost nodes"
    assert len(rt.links) == len(net.links), "json round-trip lost links"
    assert rt.to_json() == text, "json round-trip is not byte-identical"
    # spot-check a node + link survived with fields intact
    a_node = net.nodes[10]
    assert rt.node(a_node.id).to_dict() == a_node.to_dict(), "node fields changed"
    print(f"[json          ] round-trip lossless ({len(text)} bytes)")

    # --- YAML round-trip (optional; skip cleanly if PyYAML absent) --------
    try:
        import yaml  # noqa: F401
        yaml_present = True
    except ImportError:
        yaml_present = False

    if yaml_present:
        ytext = net.to_yaml()
        ry = Network.from_yaml(ytext)
        assert len(ry.nodes) == len(net.nodes) and len(ry.links) == len(net.links), \
            "yaml round-trip changed counts"
        assert ry.to_json() == text, "yaml round-trip not equivalent to source"
        print(f"[yaml          ] round-trip lossless ({len(ytext)} bytes)")
    else:
        print("[yaml          ] PyYAML absent -> optional YAML skipped (JSON path verified)")

    # --- describe() renders (text + dot) ---------------------------------
    desc = net.describe(fmt="text")
    assert desc.startswith("Network"), desc[:40]
    dot = net.describe(fmt="dot")
    assert dot.startswith("graph") and dot.rstrip().endswith("}"), dot[:40]

    print("NET SELFTEST OK")


if __name__ == "__main__":
    main()
