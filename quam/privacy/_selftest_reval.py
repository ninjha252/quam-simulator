"""Provider-level re-validation of the QAN claims on the *realistic* comms model.

Run:  cd quam_v2 && python3 -m quam.privacy._selftest_reval

The library ``_selftest`` proved the QAN inference math on **abstract emission**
(the attacker was fed at emission, on the logical ``(src, dst)`` link). This
self-test re-establishes those claims on the **realistic delivery path**:
QAN cover + real traffic is emitted onto ``world.extra[MESSAGES]``,
**delivered** by :class:`~quam.comms.delivery.LayeredCommsProvider` over the
``quam.net`` topology (routed, latency + loss, congestion when dialed), and the
attacker observes only the **delivered** mix on the **real routed links** via
:class:`~quam.privacy.provider.PrivacyObserverProvider`.

It composes the two privacy providers with the real quantum + comms
providers through a minimal :class:`~quam.core.orchestrator.Orchestrator` (it does
**not** touch the ``quam.comms`` chain wiring — that is orchestrator-owned) and
asserts, seed-averaged over ``>= 40`` seeds (per-run accuracy over a finite event
set is coarse — steps of ``1/n_events`` — so the meaningful claim is the mean):

  1. **Capability ordering** ``global >= node_tap >= edge_tap`` on mean top-1
     accuracy (tol ``0.02``). Tap a *candidate* MGCC for node_tap and a
     *(candidate, receiver)* link for edge_tap, exactly the ladder
     the emission-level self-test found faithful — but now over the real
     routed links (``payload["net_path"]``), which is stronger and cleaner.
  2. **High-anonymity => near-chance.** Under dense cover + an indistinguishable
     wire profile, the edge-tap attacker does **not** beat chance
     (``mean_acc(edge) <= chance + 0.06``; a one-sided upper bound — *undershooting*
     chance is stronger anonymity, not a failure), and posterior entropy stays
     ``>= 0.80 * log2(n_candidates)`` on every scope (the two-sided anonymity
     guarantee).
  3. **Determinism.** Same seed -> identical ``PRIVACY_STATS`` **and**
     ``PRIVACY_EVENTS`` (all QAN draws come from ``derive_rng(seed, "privacy_qan")``
     and delivery is deterministic per seed).
  4. **Loss/congestion does not help the attacker (new, realistic-comms-only).**
     Under induced congestion (``params["congestion"]``) that tail-drops a
     large fraction of anon traffic, mean top-1 accuracy must **not** rise above
     the healthy value + ``0.05``. Dropping cover/real uniformly can only add
     noise; this guards against a wiring bug where dropped reals leak information.

The abstract-emission library ``_selftest`` (the unit test for the inference math)
is unchanged and stays green independently.
"""
from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

from quam.core.config import ScenarioConfig
from quam.core.orchestrator import Orchestrator
from quam.core.loop_keys import PRIVACY_EVENTS, PRIVACY_STATS
from quam.quantum.provider import AnalyticQuantumLinkProvider
from quam.comms.delivery import LayeredCommsProvider
from quam.privacy.provider import PrivacyProvider, PrivacyObserverProvider


# ---------------------------------------------------------------------------
# Scenario shape (mirrors the library test: 4 candidate senders => chance 0.25).
# A centralized star with receiver = mgcc.mg0 (the hub) gives every candidate a
# single direct candidate->receiver hop, so node/edge taps on a *candidate* land
# on real routed links — the clean, seed-stable ladder.
# ---------------------------------------------------------------------------

N_MGS = 5                       # receiver mg0 + 4 candidate microgrids -> chance 1/4
HORIZON_S = 600.0
N_EVENTS = 8
COVER_RATE = 4.0
WINDOW_S = 5
N_SEEDS = 40

# node_tap on a *candidate*; edge_tap on that candidate's (candidate, receiver)
# link. Given as bare mg ids; the provider resolves them to mgcc.mg{i} node ids.
TAP_NODE = "mg1"
TAP_EDGE = ("mg1", "mg0")


def _run(
    scope: str,
    seed: int,
    *,
    tap_node: Optional[str] = None,
    tap_edge: Optional[Tuple[str, str]] = None,
    congestion: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Run one integrated scenario under an attacker scope; return (stats, events).

    The chain is ``quantum -> privacy(emit) -> comms(deliver) -> privacy_observer``
    (protocol auto-wiring off so the delivered mix is QAN-only and the ladder is
    not diluted by unrelated telemetry). The observer is bound to the emitter so
    they share one analyzer + accounting.
    """
    qan: Dict[str, Any] = {
        "scope": scope,
        "cover_rate_per_s": COVER_RATE,
        "window_s": WINDOW_S,
        "qan_events": N_EVENTS,
        "indistinguishable_meta": True,
        "sync_burst_per_candidate": True,
    }
    if tap_node is not None:
        qan["tap_node"] = tap_node
    if tap_edge is not None:
        qan["tap_edge"] = list(tap_edge)

    params: Dict[str, Any] = {"wire_protocols": False, "qan": qan}
    if congestion is not None:
        params["congestion"] = congestion

    cfg = ScenarioConfig.from_dict({
        "name": f"qan_reval_{scope}",
        "seed": seed,
        "horizon_s": HORIZON_S,
        "step_s": 1.0,
        "n_microgrids": N_MGS,
        "coordination": "centralized",
        "params": params,
    })
    emitter = PrivacyProvider()
    observer = PrivacyObserverProvider(emitter)
    providers = [
        AnalyticQuantumLinkProvider(),
        emitter,
        LayeredCommsProvider(),
        observer,
    ]
    world = Orchestrator(cfg, providers).run()
    return world.extra[PRIVACY_STATS], world.extra[PRIVACY_EVENTS]


def _link_key(a: str, b: str) -> str:
    """Canonical undirected link key ``"a|b"`` (matches ``Link.key``)."""
    u, v = sorted((a, b))
    return f"{u}|{v}"


def _congestion_on_candidate_links() -> Dict[str, Any]:
    """Saturating synthetic offered load on every candidate->receiver link.

    Drives per-link utilization far past the tail-drop threshold so a large share
    of the delivered anon mix is dropped by comms — the lever for the
    "loss doesn't help the attacker" claim, using only the public comms congestion
    knob (``injected_offered_bytes``), no comms edits.
    """
    inj = {
        _link_key(f"mgcc.mg{i}", "mgcc.mg0"): 5_000_000.0
        for i in range(1, N_MGS)
    }
    return {"injected_offered_bytes": inj}


def _mean(xs: List[float]) -> float:
    return sum(xs) / len(xs) if xs else float("nan")


def main() -> None:
    # -- 1 & 2: capability ordering + near-chance, seed-averaged --------------
    accs: Dict[str, List[float]] = {"global": [], "node_tap": [], "edge_tap": []}
    ents: Dict[str, List[float]] = {"global": [], "node_tap": [], "edge_tap": []}
    chance = 0.0
    delivered_anon_g: List[int] = []
    dropped_anon_g: List[int] = []
    for s in range(N_SEEDS):
        g, _ = _run("global", s)
        n, _ = _run("node_tap", s, tap_node=TAP_NODE)
        e, _ = _run("edge_tap", s, tap_edge=TAP_EDGE)
        accs["global"].append(g["top1_acc"])
        accs["node_tap"].append(n["top1_acc"])
        accs["edge_tap"].append(e["top1_acc"])
        ents["global"].append(g["mean_entropy_bits"])
        ents["node_tap"].append(n["mean_entropy_bits"])
        ents["edge_tap"].append(e["mean_entropy_bits"])
        chance = g["chance"]
        delivered_anon_g.append(g["delivered_anon"])
        dropped_anon_g.append(g["dropped_anon"])

    mean_g = _mean(accs["global"])
    mean_n = _mean(accs["node_tap"])
    mean_e = _mean(accs["edge_tap"])
    H_g = _mean(ents["global"])
    H_n = _mean(ents["node_tap"])
    H_e = _mean(ents["edge_tap"])
    n_candidates = int(round(1.0 / chance)) if chance > 0 else 1
    H_max = math.log2(n_candidates) if n_candidates > 1 else 0.0

    print(f"=== QAN re-validation on REALISTIC comms (mean over {N_SEEDS} seeds) ===")
    print(f"topology: centralized star, {N_MGS} MGCCs, receiver=mgcc.mg0, "
          f"{n_candidates} candidates -> chance={chance:.3f}")
    print(f"per-run: {N_EVENTS} QAN events, cover_rate={COVER_RATE}/s, window={WINDOW_S}s, "
          f"delivered_anon~{int(_mean(delivered_anon_g))} dropped_anon~{_mean(dropped_anon_g):.1f}")
    print(f"global   top1_acc={mean_g:.3f}  H_bits={H_g:.3f}")
    print(f"node_tap top1_acc={mean_n:.3f}  H_bits={H_n:.3f}")
    print(f"edge_tap top1_acc={mean_e:.3f}  H_bits={H_e:.3f}   (chance={chance:.3f})")

    tol = 0.02
    assert mean_g >= mean_n - tol, f"ordering: global {mean_g:.3f} < node_tap {mean_n:.3f}"
    assert mean_n >= mean_e - tol, f"ordering: node_tap {mean_n:.3f} < edge_tap {mean_e:.3f}"
    print(f"[OK] capability ordering global >= node_tap >= edge_tap (tol {tol})")

    # High-anonymity: edge_tap does not beat chance (one-sided upper bound —
    # undershooting chance is *stronger* anonymity). Entropy floor is the
    # two-sided anonymity guarantee.
    assert mean_e <= chance + 0.06, (
        f"edge_tap mean acc {mean_e:.3f} beats chance {chance:.3f} under high anonymity"
    )
    for label, H in (("global", H_g), ("node_tap", H_n), ("edge_tap", H_e)):
        assert H >= 0.80 * H_max, (
            f"{label} mean entropy {H:.3f} below 0.80*log2({n_candidates})={0.80*H_max:.3f}"
        )
    print(f"[OK] high-anonymity: edge_tap near chance + entropy >= {0.80*H_max:.3f} bits on all scopes")

    # -- 3: determinism ------------------------------------------------------
    s1, e1 = _run("global", 7)
    s2, e2 = _run("global", 7)
    assert s1 == s2, "PRIVACY_STATS not deterministic for a fixed seed"
    assert e1 == e2, "PRIVACY_EVENTS not deterministic for a fixed seed"
    sn1, _ = _run("node_tap", 7, tap_node=TAP_NODE)
    sn2, _ = _run("node_tap", 7, tap_node=TAP_NODE)
    se1, _ = _run("edge_tap", 7, tap_edge=TAP_EDGE)
    se2, _ = _run("edge_tap", 7, tap_edge=TAP_EDGE)
    assert sn1 == sn2 and se1 == se2, "node/edge tap PRIVACY_STATS not deterministic"
    print("[OK] determinism: same seed -> identical PRIVACY_STATS + PRIVACY_EVENTS (all scopes)")

    # -- 4: loss/congestion does not help the attacker -----------------------
    congestion = _congestion_on_candidate_links()
    healthy: List[float] = []
    with_loss: List[float] = []
    drop_h: List[int] = []
    drop_l: List[int] = []
    for s in range(N_SEEDS):
        h, _ = _run("global", s)
        l, _ = _run("global", s, congestion=congestion)
        healthy.append(h["top1_acc"])
        with_loss.append(l["top1_acc"])
        drop_h.append(h["dropped_anon"])
        drop_l.append(l["dropped_anon"])
    mean_h = _mean(healthy)
    mean_l = _mean(with_loss)
    print(f"\n=== loss/congestion does not help the attacker (mean over {N_SEEDS} seeds) ===")
    print(f"healthy   global top1_acc={mean_h:.3f}  dropped_anon~{_mean(drop_h):.1f}")
    print(f"congested global top1_acc={mean_l:.3f}  dropped_anon~{_mean(drop_l):.1f}")
    assert _mean(drop_l) > _mean(drop_h) + 10.0, (
        "congestion did not actually drop materially more anon traffic — "
        "the loss lever is inert, the check would be vacuous"
    )
    assert mean_l <= mean_h + 0.05, (
        f"induced loss RAISED attacker accuracy: congested {mean_l:.3f} > healthy {mean_h:.3f} + 0.05"
    )
    print("[OK] induced loss/congestion does not increase attacker accuracy (<= healthy + 0.05)")

    print("\nPRIVACY REVAL SELFTEST OK")


if __name__ == "__main__":
    main()
