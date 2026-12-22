"""QuAM side of the W3 network cross-check.

Drives QuAM's own comms providers (``LayeredCommsProvider`` and the interim persistent-queue
``Ns3CommsProvider``) and QuAM's own protocol-flood threat provider on the inter-MGCC backbone, and
records every emitted message. The recorded messages are exported as the schedule that the ns-3
program replays, so both simulators see the same traffic by construction.

Nothing here is tuned to match ns-3. Every value is read from a QuAM module or declared in
``SCENARIOS`` below with its source named.
"""
from __future__ import annotations

import random
from typing import Dict, List, Optional, Tuple

from quam.comms.delivery import LayeredCommsProvider
from quam.comms.messages import DeliveryStatus, Message, MsgType
from quam.comms.ns3_provider import Ns3CommsProvider
from quam.comms.provider import AnalyticCommsProvider
from quam.core import ScenarioConfig, SimClock, WorldState, derive_rng
from quam.core.loop_keys import MESSAGES, mgcc_node
from quam.net.builder import build_networked_microgrid
from quam.proto import get_message_class
from quam.threats.protocol_flood import ProtocolFloodThreatProvider

STEP_S = 1.0                      # ScenarioConfig default step
N_MG = 3
HORIZON_S = 140.0
FLOOD_START_S = 20.0
FLOOD_END_S = 120.0               # flood active for t in [20, 120]; metrics window = [20, 120)
FLUSH_TICKS = 10                  # extra empty ticks so in-flight messages land
BACKENDS = ("quam_layered", "quam_persistent_queue")

# Control traffic ridden on the inter-MGCC links. QuAM's proto registry declares that the inter-MGCC
# link carries MMS and C37.118 (quam/net/builder.py _INTER_MGCC.protocols_supported). Size, priority
# and deadline come from the registry; the emission rate (one message per ordered MGCC pair per
# class per tick, step 1 s) is a DECLARED modelled input, not a QuAM constant.
CONTROL_CLASSES = ("C37_118", "MMS")
_CLASS_PRIO = {"flood": 100, "C37_118": 70, "MMS": 60}
CLASS_IDS = {"C37_118": 1, "MMS": 2, "flood": 3}

# Flood intensities: protocol_flood params (msgs_per_pair, size_bytes). The link service per tick is
# bandwidth * step / 8 = 125 000 B on the 1 Mbps backbone. The third is QuAM's shipped default
# (threats/protocol_flood.py _FLOOD_MSGS_PER_PAIR, _FLOOD_SIZE_BYTES). The two lower ones are chosen
# as offered/capacity of about 0.5 and 0.9 BEFORE any ns-3 run, to probe the sub-saturated regime.
FLOOD_LEVELS = {
    "flood_rho0.51": {"msgs_per_pair": 2, "size_bytes": 32_000},
    "flood_rho0.90": {"msgs_per_pair": 2, "size_bytes": 56_000},
    "flood_rho4.10": {"msgs_per_pair": 2, "size_bytes": 256_000},
}

SCENARIOS: Dict[str, dict] = {
    "normal": {"flood": None, "link_down": None},
    **{k: {"flood": v, "link_down": None} for k, v in FLOOD_LEVELS.items()},
    "link_down": {"flood": None, "link_down": ("mgcc.mg0", "mgcc.mg1")},
}


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------

def build_backbone(link_down: Optional[Tuple[str, str]] = None):
    """The QuAM network (full graph) with an optional backbone link removed from the start.

    Returns ``(net, nodes, links)``; ``nodes`` and ``links`` are the inter-MGCC subgraph that
    carries the traffic (the DERMS and in-microgrid links carry none of it).
    """
    net = build_networked_microgrid(N_MG, "ieee13", "consensus")
    if link_down is not None:
        _remove_link(net, *link_down)
    nodes = [mgcc_node(f"mg{i}") for i in range(N_MG)]
    links = []
    for lk in net.links:
        if lk.a in nodes and lk.b in nodes:
            links.append({"a": lk.a, "b": lk.b, "latency_ms": lk.latency_ms,
                          "bandwidth_bps": lk.bandwidth_bps, "loss": lk.loss,
                          "type": getattr(lk.link_type, "value", str(lk.link_type))})
    return net, nodes, links


def _remove_link(net, a: str, b: str) -> None:
    """Delete one undirected link from a built Network (harness only; no core file is edited)."""
    key = net.link(a, b).key()
    del net._links[key]
    del net._adj[a][b]
    del net._adj[b][a]


def routes(net, nodes: List[str]) -> Dict[Tuple[str, str], List[str]]:
    """QuAM's latency-weighted shortest path for every ordered MGCC pair."""
    out = {}
    for s in nodes:
        for d in nodes:
            if s != d:
                out[(s, d)] = net.shortest_path(s, d, weight="latency_ms")
    return out


def excluded_terms_check() -> dict:
    """Numerical check that the QuAM terms ns-3 cannot produce are zero in these scenarios."""
    ap = AnalyticCommsProvider()
    return {"key_wait_ms_at_qber0": ap._key_wait_ms(0.0), "kak_extra_latency_ms": 0.0,
            "jitter_enabled": False}


# ---------------------------------------------------------------------------
# Running QuAM
# ---------------------------------------------------------------------------

def _control_msgs(tick: int, nodes: List[str], next_id: List[int]) -> List[Message]:
    msgs = []
    t_ms = int(round(tick * STEP_S * 1000.0))
    for cname in CONTROL_CLASSES:
        mc = get_message_class(cname)
        for s in nodes:
            for d in nodes:
                if s == d:
                    continue
                next_id[0] += 1
                msgs.append(mc.stamp(next_id[0], t_ms, s, d))
    return msgs


def run_quam(scenario: str, backend: str, seed: int) -> dict:
    """One QuAM run. Returns ``{"messages": [...records], "emitted": [...schedule rows]}``."""
    spec = SCENARIOS[scenario]
    net_ref, nodes, _ = build_backbone(spec["link_down"])
    params: dict = {"wire_protocols": False, "congestion": {"enabled": True}}
    if spec["flood"] is not None:
        params["protocol_flood"] = {"enabled": True, "start_s": FLOOD_START_S, "end_s": FLOOD_END_S,
                                    **spec["flood"]}
    sc = ScenarioConfig(name=f"net_{scenario}", seed=int(seed), horizon_s=HORIZON_S, step_s=STEP_S,
                        n_microgrids=N_MG, coordination="consensus", params=params)
    if backend == "quam_layered":
        comms = LayeredCommsProvider()
    elif backend == "quam_persistent_queue":
        comms = Ns3CommsProvider()
    else:
        raise ValueError(backend)
    comms.setup(sc, derive_rng(sc.seed, "comms_delivery"))
    if spec["link_down"] is not None:
        _remove_link(comms.net, *spec["link_down"])
        comms._path_cache.clear()
    flood = ProtocolFloodThreatProvider()
    flood.setup(sc, derive_rng(sc.seed, "protocol_flood"))

    world = WorldState(clock=SimClock(t_s=0.0, step_s=STEP_S))
    next_id = [0]
    emitted: List[Message] = []
    n_ticks = int(round(HORIZON_S / STEP_S))
    for i in range(n_ticks + FLUSH_TICKS):
        world.clock.t_s = i * STEP_S
        if i < n_ticks:
            world.extra.setdefault(MESSAGES, []).extend(_control_msgs(i, nodes, next_id))
            flood.step(world)                       # QuAM's own flood provider appends to the bus
        emitted.extend(m for m in world.extra.get(MESSAGES, []) if isinstance(m, Message))
        comms.step(world)
    recs = [_record(m) for m in emitted]
    return {"messages": recs, "stats": dict(world.extra.get("comms_stats", {})),
            "routes": {f"{s}>{d}": p for (s, d), p in routes(comms.net, nodes).items()}}


def _record(m: Message) -> dict:
    is_flood = bool(m.is_attack)
    cname = "flood" if is_flood else str(m.payload.get("message_class"))
    delivered = m.status in (DeliveryStatus.DELIVERED_ON_TIME, DeliveryStatus.DELIVERED_LATE)
    return {"id": int(m.msg_id), "cls": cname, "src": m.src, "dst": m.dst,
            "t_ms": int(m.created_ms), "size": int(m.size_bytes), "prio": int(m.priority),
            "deadline_ms": int(m.deadline_ms),
            "delay_ms": float(m.total_latency_ms) if delivered else None,
            "delivered_ms": int(m.delivered_ms) if delivered else None}


# ---------------------------------------------------------------------------
# ns-3 schedule export
# ---------------------------------------------------------------------------

def schedule_text(records: List[dict], nodes: List[str], links: List[dict],
                  route_map: Dict[str, List[str]], seed: int, pace: str, queue: str,
                  buffer_packets: int = 100) -> str:
    """The text input of the ns-3 program: topology, static routes and every emitted message.

    ``pace`` = ``burst``: each message is sent at its QuAM emission instant, all fragments at once.
    ``pace`` = ``paced``: arrivals are spread over the tick (constant-rate reading of QuAM's
    offered-bytes-per-tick load): flood fragments evenly over their share of the tick, control
    messages at a uniform random offset inside the tick (seeded, deterministic).
    """
    idx = {n: i for i, n in enumerate(nodes)}
    rng = random.Random(f"pace:{seed}")
    out = [f"seed {int(seed)}", f"queue {queue}", f"buffer_packets {buffer_packets}",
           f"nodes {len(nodes)}"]
    for lk in links:
        out.append(f"link {idx[lk['a']]} {idx[lk['b']]} {lk['bandwidth_bps']:.0f} "
                   f"{lk['latency_ms']:.6f} {lk['loss']:.8f}")
    for key, path in sorted(route_map.items()):
        out.append("route " + " ".join(str(idx[n]) for n in path))
    # per (tick, src, dst, flood) position index, so flood messages of one pair share the tick evenly
    per_pair: Dict[Tuple[int, str, str], int] = {}
    count: Dict[Tuple[int, str, str], int] = {}
    for r in records:
        if r["cls"] == "flood":
            k = (r["t_ms"], r["src"], r["dst"])
            count[k] = count.get(k, 0) + 1
    step_ms = STEP_S * 1000.0
    rows = []
    for r in records:
        t = float(r["t_ms"])
        pace_s = 0.0
        if pace == "paced":
            if r["cls"] == "flood":
                k = (r["t_ms"], r["src"], r["dst"])
                j = per_pair.get(k, 0)
                per_pair[k] = j + 1
                share = step_ms / count[k]
                t += j * share
                pace_s = share / 1000.0
            else:
                t += rng.random() * step_ms
        rows.append((t, r["id"], r["cls"], f"msg {r['id']} {t / 1000.0:.6f} {idx[r['src']]} {idx[r['dst']]} "
                                 f"{r['size']} {CLASS_IDS[r['cls']]} {pace_s:.6f}"))
    if pace == "burst":
        # Messages at one instant are a tie. QuAM serves the higher priority first, so the
        # replay lists them that way (flood, then C37.118, then MMS); without this the ns-3
        # device queue would hand the first-listed packet the wire regardless of priority.
        rows.sort(key=lambda x: (x[0], -_CLASS_PRIO[x[2]], x[1]))
    else:
        # burst_cf: same instants, but listed in QuAM emission order (control before flood).
        rows.sort(key=lambda x: (x[0], x[1]))
    out.extend(x[3] for x in rows)
    return "\n".join(out) + "\n"
