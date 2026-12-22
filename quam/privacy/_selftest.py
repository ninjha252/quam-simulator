"""Self-test for the QAN privacy subpackage.

Run:  cd quam_v2 && python3 -m quam.privacy._selftest

Builds several QAN events (cover + real anonymous notify) and runs the
``TrafficAnalyzer`` under each attacker observability scope (``global`` /
``node_tap`` / ``edge_tap``) over *identical* emitted traffic. Asserts:

  * the capability ordering on deanonymization top-1 accuracy holds *in
    expectation* (averaged over seeds): global >= node_tap >= edge_tap. The
    ordering is asserted on the seed-averaged accuracy rather than a single run,
    because per-run top-1 accuracy over a finite event set is coarse-grained and
    noisy; the meaningful capability claim is the expected one;
  * calibration / abstain metrics (Brier, ECE, abstain rate, top-1 prob) are
    computed and lie in their valid ranges (checked per-scope on one seed);
  * a high-anonymity configuration (dense cover, indistinguishable wire profile)
    keeps the edge-tap attacker at chance and the global attacker's posterior
    entropy near the uniform bound (strong-anonymity / near-chance check).
"""
from __future__ import annotations

import math
import random
from typing import Dict, List, Optional, Tuple

from quam.comms.messages import Message
from quam.privacy import (
    AttackerObservationConfig,
    CoverTrafficTracker,
    DeanonReport,
    ObservationScope,
    QANConfig,
    QANOrchestrator,
    TrafficAnalyzer,
)


NODES = ["mg0", "mg1", "mg2", "mg3", "mg4"]
RECEIVER = "mg0"
# Candidate senders for every event = all non-receiver nodes (chance = 1/4).
CANDIDATES = [n for n in NODES if n != RECEIVER]

# A spread of events: (true_sender, t_event_s). True sender rotates across the
# candidate pool so accuracy is not an artifact of one fixed answer.
EVENTS: List[Tuple[str, int]] = [
    ("mg1", 100),
    ("mg2", 220),
    ("mg3", 340),
    ("mg4", 460),
    ("mg1", 580),
    ("mg2", 700),
    ("mg3", 820),
    ("mg4", 940),
]


def _msg_id_fn():
    counter = {"n": 0}

    def _next() -> int:
        counter["n"] += 1
        return counter["n"]

    return _next


def _run_scope(
    scope: ObservationScope,
    *,
    seed: int,
    cfg: QANConfig,
    tap_node: Optional[str] = None,
    tap_edge: Optional[Tuple[str, str]] = None,
) -> Tuple[Dict[str, float], CoverTrafficTracker, List[Message]]:
    """Emit all events and deanonymize them under one attacker scope.

    A fresh RNG seeded identically per scope means every scope sees the *same*
    emitted traffic; only the observability filter + scope gains differ.
    """
    rng = random.Random(seed)
    obs_cfg = AttackerObservationConfig(scope=scope, tap_node=tap_node, tap_edge=tap_edge)
    analyzer = TrafficAnalyzer(sender_candidates=NODES, observation_cfg=obs_cfg)
    tracker = CoverTrafficTracker()
    emitted: List[Message] = []

    orch = QANOrchestrator(
        rng=rng,
        cfg=cfg,
        msg_id_fn=_msg_id_fn(),
        emit_fn=emitted.append,
        cover_tracker=tracker,
        analyzer=analyzer,
    )

    specs = []
    for true_sender, t_event_s in EVENTS:
        spec = orch.schedule_event(
            true_sender=true_sender,
            candidates=NODES,
            receiver=RECEIVER,
            t_event_s=t_event_s,
        )
        specs.append((spec, true_sender, t_event_s))

    report = DeanonReport()
    for i, (spec, true_sender, t_event_s) in enumerate(specs):
        analyzer.arm_event(spec)
        result = analyzer.infer_sender()
        report.record_inference(
            event_id=f"{scope.value}_ev{i}",
            t_event_s=t_event_s,
            receiver=RECEIVER,
            true_sender=true_sender,
            result=result,
        )

    return report.summarize_privacy(), tracker, emitted


def _assert_metrics_in_range(scope: str, m: Dict[str, float]) -> None:
    assert m["n_events"] == len(EVENTS), (scope, m["n_events"])
    for key in (
        "deanon_top1_acc",
        "deanon_abstain_rate",
        "deanon_brier_top1",
        "deanon_ece_top1",
        "deanon_top1prob_mean",
    ):
        v = m[key]
        assert v is not None and not math.isnan(v), (scope, key, "is NaN")
    # Accuracy / abstain / ECE are probabilities in [0, 1].
    assert 0.0 <= m["deanon_top1_acc"] <= 1.0, (scope, m["deanon_top1_acc"])
    assert 0.0 <= m["deanon_abstain_rate"] <= 1.0, (scope, m["deanon_abstain_rate"])
    assert 0.0 <= m["deanon_ece_top1"] <= 1.0, (scope, m["deanon_ece_top1"])
    # Brier on a binary outcome with prob in [0,1] lies in [0, 1].
    assert 0.0 <= m["deanon_brier_top1"] <= 1.0, (scope, m["deanon_brier_top1"])
    # Mean top-1 confidence is a probability.
    assert 0.0 <= m["deanon_top1prob_mean"] <= 1.0, (scope, m["deanon_top1prob_mean"])
    # Posterior entropy is non-negative and bounded by log2(#candidates).
    assert m["deanon_entropy_mean_bits"] >= -1e-9, (scope, m["deanon_entropy_mean_bits"])
    assert m["deanon_entropy_mean_bits"] <= math.log2(len(CANDIDATES)) + 1e-6, (
        scope, m["deanon_entropy_mean_bits"]
    )


def main() -> None:
    seed = 1234
    chance = 1.0 / len(CANDIDATES)

    # High-anonymity QAN configuration: dense cover, indistinguishable wire,
    # per-candidate synchronized burst -> the real notify is well-mixed.
    cfg = QANConfig(
        cover_rate_per_s=4.0,
        window_s=5,
        mixing_delay_ms=40,
        sync_burst_per_candidate=True,
        indistinguishable_meta=True,
    )

    # Capability ladder by how many candidate->receiver links the attacker can
    # watch:
    #   * global   sees every candidate->receiver link (full comparative signal);
    #   * node_tap on a single *candidate* (mg1) sees only links incident to mg1,
    #     i.e. one candidate's own traffic -> no cross-candidate comparison, so it
    #     collapses to ~chance but still strictly above edge_tap (looser filter);
    #   * edge_tap sees exactly one (candidate, receiver) link -> least of all.
    # Tapping the *receiver* node is deliberately avoided: it would see all
    # incoming links and degenerate to ~global.
    tap_node = "mg1"
    tap_edge = ("mg1", RECEIVER)

    m_global, tracker_g, emitted_g = _run_scope(
        ObservationScope.GLOBAL, seed=seed, cfg=cfg
    )
    m_node, _, _ = _run_scope(
        ObservationScope.NODE_TAP, seed=seed, cfg=cfg, tap_node=tap_node
    )
    m_edge, _, _ = _run_scope(
        ObservationScope.EDGE_TAP, seed=seed, cfg=cfg, tap_edge=tap_edge
    )

    # --- metrics computed and in range for every scope ----------------------
    _assert_metrics_in_range("global", m_global)
    _assert_metrics_in_range("node_tap", m_node)
    _assert_metrics_in_range("edge_tap", m_edge)

    # --- cover + real traffic actually emitted ------------------------------
    cov = tracker_g.get_summary()
    assert cov["real_qan_messages_total"] == len(EVENTS), cov
    assert cov["cover_messages_total"] > 0, cov
    assert 0.0 < cov["cover_overhead_ratio"] <= 1.0, cov
    n_real = sum(1 for msg in emitted_g if msg.msg_type.value == "qan_notify")
    n_cover = sum(1 for msg in emitted_g if msg.msg_type.value == "cover")
    assert n_real == len(EVENTS), n_real
    assert n_cover > 0, n_cover

    print("=== QAN deanonymization: per-scope metrics (seed=%d) ===" % seed)
    print(f"chance (1/{len(CANDIDATES)})          = {chance:.3f}")
    for label, m in (("global", m_global), ("node_tap", m_node), ("edge_tap", m_edge)):
        print(
            f"{label:8s} top1_acc={m['deanon_top1_acc']:.3f}  "
            f"abstain={m['deanon_abstain_rate']:.3f}  "
            f"brier={m['deanon_brier_top1']:.3f}  ece={m['deanon_ece_top1']:.3f}  "
            f"H_bits={m['deanon_entropy_mean_bits']:.3f}"
        )
    print(
        f"cover: {cov['cover_messages_total']} msgs, "
        f"overhead_ratio={cov['cover_overhead_ratio']:.3f}, "
        f"{cov['cover_messages_per_real_event']:.1f} cover/event"
    )

    # --- capability ordering on SEED-AVERAGED accuracy ----------------------
    # Per-run top-1 accuracy over a finite event set is coarse (steps of
    # 1/len(EVENTS)) and noisy, so the capability ordering is the *expected*
    # claim. Average over several seeds (identical traffic per seed across
    # scopes) and assert global >= node_tap >= edge_tap on the means.
    n_seeds = 40
    accs = {ObservationScope.GLOBAL: [], ObservationScope.NODE_TAP: [], ObservationScope.EDGE_TAP: []}
    for s in range(n_seeds):
        g, _, _ = _run_scope(ObservationScope.GLOBAL, seed=s, cfg=cfg)
        n, _, _ = _run_scope(ObservationScope.NODE_TAP, seed=s, cfg=cfg, tap_node=tap_node)
        e, _, _ = _run_scope(ObservationScope.EDGE_TAP, seed=s, cfg=cfg, tap_edge=tap_edge)
        accs[ObservationScope.GLOBAL].append(g["deanon_top1_acc"])
        accs[ObservationScope.NODE_TAP].append(n["deanon_top1_acc"])
        accs[ObservationScope.EDGE_TAP].append(e["deanon_top1_acc"])

    mean_g = sum(accs[ObservationScope.GLOBAL]) / n_seeds
    mean_n = sum(accs[ObservationScope.NODE_TAP]) / n_seeds
    mean_e = sum(accs[ObservationScope.EDGE_TAP]) / n_seeds

    print(f"\n=== capability ordering (mean top1_acc over {n_seeds} seeds) ===")
    print(f"global   = {mean_g:.3f}")
    print(f"node_tap = {mean_n:.3f}")
    print(f"edge_tap = {mean_e:.3f}   (chance = {chance:.3f})")

    tol = 1e-9
    assert mean_g >= mean_n - tol, f"mean global ({mean_g:.3f}) < node_tap ({mean_n:.3f})"
    assert mean_n >= mean_e - tol, f"mean node_tap ({mean_n:.3f}) < edge_tap ({mean_e:.3f})"

    # --- high-anonymity / near-chance checks --------------------------------
    # The edge-tap attacker (minimal observability, strongest regularization)
    # is held at chance under dense cover + indistinguishable wire.
    assert abs(mean_e - chance) <= 0.06, (
        f"edge_tap mean acc {mean_e:.3f} not near chance {chance:.3f} under high anonymity"
    )
    # Global attacker's posterior entropy stays near the uniform bound on every
    # scope's single-seed run (mass is near-uniform under strong anonymity).
    for label, m in (("global", m_global), ("node_tap", m_node), ("edge_tap", m_edge)):
        assert m["deanon_entropy_mean_bits"] >= 0.80 * math.log2(len(CANDIDATES)), (
            label, m["deanon_entropy_mean_bits"]
        )

    print("PRIVACY SELFTEST OK")


if __name__ == "__main__":
    main()
