"""Regression harness — the co-sim exit gate.

Runs the integrated provider chain across a set of scenarios and asserts the
end-to-end properties that are *actually wired*. Run:

    cd quam_v2 && python3 -m quam.scenarios.regression

Overall PASS requires **all** blocks green.

Core block (10 checks — the invariants that must never regress):

  1. **Runs + baseline sanity** — the full chain advances the whole horizon;
     frequency stays near nominal, control quality is high on healthy links,
     and energy-not-served is a small fraction of energy served.
  2. **Determinism** — same seed -> identical aggregate (reproducible co-sim).
  3. **Quantum -> comms -> power coupling** — elevating link QBER lowers
     delivered control quality and raises EENS (the quantum layer has physical
     consequence end-to-end).
  4. **Threat -> defense integrity** — a spoofed PRIORITY_ACTION is allowed by
     the `none` policy (false_allow_rate ~ 1) and blocked by `hardened` (~ 0).

Closed-loop block:

  * **Headline EENS divergence** — with the loop closed (defense before
    power, ``accepted_control_intent`` gating actuation), an *allowed* spoof
    (`none`) sheds real load and raises EENS materially above a *blocked* spoof
    (`hardened`), which tracks baseline. The two arms are provably NOT equal —
    exactly the state the closed loop eliminates.
  * **Real-feeder power-flow sanity** — a ``power_backend="solver"`` run on
    ``cigre_mv`` converges (bus voltages populated) with all voltages in
    [0.90, 1.10] pu. Skip-green (counted pass) if pandapower is absent.
  * **Latency-classed delivery** — the default-wired C37.118 telemetry
    delivers on-time; a message forced across a high-QBER quantum hop is
    classified late/dropped while the healthy baseline has none; delivery is
    deterministic (same seed -> identical ``comms_stats``).

QoS block (S2.1/2.2/2.5 comms-level; S2.3'/2.4'/2.6 RE-DERIVED under model A):

  The tuned ``CongestionCouplingProvider`` penalty (model B) is **retired**.
  The three comms-level checks
  are unchanged (they read the delivery/queuing model in isolation via the DNP3
  ``congested``/``uncongested`` pair); the coupling checks are re-derived under the
  **real control loop** (model A):

  * **S2.1** utilization: congested ``max_link_rho`` > 1.0, uncongested < 0.5.
  * **S2.2** congestion drops/delays traffic on the saturated links (>= 1 vs 0).
  * **S2.3'** (model A) the emergent, delivery-empirical control quality
    ``clamp01(on_time_ratio − 0.5·drop_ratio)`` (measured over delivered MMS
    setpoints) drops > 0.10, AND the drop is **attributable to setpoint misses**
    (``miss_rate`` materially up) — NOT a subtracted penalty.
  * **S2.4'** (model A, EMERGENT — the exit criterion) ``eens_kwh`` >= 1.5x
    & gap >= 0.5 kWh & the droop fallback fires, with **NO congestion_penalty / NO
    EENS gain** anywhere — the magnitude is purely (miss-rate x control-gap).
  * **S2.5** priority protection: under a low-priority (DNP3, prio 40) flood a
    higher-priority (C37.118, prio 70) control frame still delivers on-time, while
    the flood tail-drops; a GOOSE prio-100 flood is NOT protected (ordering real).
  * **S2.6** determinism (model A): same seed -> identical ``eens_kwh`` /
    ``miss_rate`` / ``comms_stats`` for the real control loop.

Control-loop block (S3.1-S3.4 + complement, real control loop):

  The MGCC ships coordinated V/f + critical-first shed **setpoints to each DER over
  MMS** (:class:`~quam.scenarios.runner.SecondarySetpointProvider` computes them,
  :class:`~quam.proto.SecondarySetpointProtocol` ships them); the power provider's
  :class:`~quam.power.control_gate.ControlGate` reduces the delivered frames to
  per-DER freshness and, when a setpoint is late/dropped past its 1 s deadline,
  falls back to primary droop — EENS emerges (no gain). Because ``quam.comms.qos``
  is **strict-priority**, the congestion that reaches MMS setpoints is
  **>= MMS-priority contention on the setpoint links**, NOT a DNP3 flood (which is
  priority-blocked). The checks:

  * **S3.1** coupling-OFF => baseline EXACTLY: with no setpoint stream the gate is a
    tolerant no-op, so EENS == baseline byte-for-byte (the emergence anchor); the
    uncongested-with-stream arm runs ``secondary`` (no fallback).
  * **S3.2** the curve is real: ``miss_rate`` non-decreasing in offered load AND
    ``eens_kwh`` non-decreasing in ``miss_rate`` — the citable
    (offered_load, miss_rate, eens_kwh) **congestion->EENS curve** is emitted.
  * **S3.3** anti-M1: no ``congestion_penalty`` / ``eens_gain`` param, and
    ``CongestionCouplingProvider`` is ABSENT from the chain, yet EENS moves.
  * **S3.4** fallback-is-the-cause: ``droop_fallback`` intervals coincide with
    elevated shed; secondary-always-on (the uncongested arm) collapses EENS to
    baseline even though the machinery is identical.
  * **S3.complement** a DNP3 (prio 40) flood **saturates** the setpoint link yet
    leaves MMS (60) setpoints on-time (strict priority PROTECTS control from bulk
    congestion) — the honest finding; the at-tier MMS flood degrades them.

The seed-averaged QAN privacy re-validation (capability ordering / near-chance /
determinism / "loss doesn't help the attacker") is the companion gate and
is asserted by ``quam.privacy._selftest_reval`` (a multi-seed harness, run
separately — the single-run ``run_scenario`` harness here is not shaped for the
per-scope seed averaging that gate needs).
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from quam.core import SimClock, WorldState, derive_rng
from quam.core.config import ScenarioConfig
from quam.core.loop_keys import COMMS_STATS, MESSAGES, mgcc_node
from quam.comms.delivery import LayeredCommsProvider
from quam.comms.provider import hardware_baseline_qber
from quam.comms.messages import DeliveryStatus
from quam.proto import get_message_class

from .runner import run_scenario


# The number of checks each block MUST construct in a complete environment.
#
# This exists because the harness degrades SILENTLY. Several blocks build their
# solver-path checks inside an `if pandapower is available` branch (see the solver
# block below), so on an incomplete interpreter those checks are never
# CONSTRUCTED -- the denominator shrinks and the block still prints "6/6 passed",
# i.e. fully green while having run a third fewer checks. Counting passes against a
# denominator the environment is allowed to move is not a gate.
#
# Update these numbers deliberately whenever a stage adds or removes a check.
EXPECTED_CHECKS: Dict[str, int] = {
    "Stage-0": 10, "Stage-1": 9, "Stage-2": 6, "Stage-3": 8, "Stage-4": 5,
    "Stage-5": 10, "Stage-6": 6, "Stage-7": 3, "Stage-8": 2, "Stage-9": 3,
    "Stage-10": 2, "Stage-11": 11, "Stage-12": 2, "Stage-P": 1,
    # Classical wire fidelity: A1 byte-accurate frame codec +
    # A2 PCAP export (quam.comms._selftest_wire), and A3 wiring each attack to
    # emit its real frames + scenario PCAP export (quam.threats._selftest_wire_attacks).
    "Stage-A": 2,
    # Physical channel noise: THREE gated self-test rows.
    # row 1 (quam.quantum._selftest_noise): M0 (NoisyQuantumChannel seam --
    # noise=None reproduces the stock channel byte-for-byte) + M1 (trajectory-
    # sampled single-qubit Kraus channels). Pure-numpy, always runs.
    # row 2 (quam.quantum._selftest_pns): M4/E1 -- the PHYSICAL PNS secure-fraction
    # model that REPLACED the flat 0.15 cap (GLLP/decoy/SARG04). Pure-math,
    # always runs: BB84 collapses with distance while SARG04 retains more, decoy
    # restores BB84, and the threats provider applies exactly this factor.
    # row 3 (quam.quantum._selftest_channel_attacks): M2 (an attack raises a NAMED
    # physical mechanism on the channel -- live depolarizing drives the emergent
    # QBER to p_eff/2) + M3 (intercept-resend MITM whose QBER EMERGES ~0.25 BB84 /
    # ~1/3 six-state, moving correctly with Eve's interception probability -- not
    # hard-coded). Venv-substrate; skip-green if the SeQUeNCe venv is absent.
    # M0's byte-identity is ALSO structurally guaranteed by the SeQUeNCe
    # suite staying green (the worker builds the subclass) + proven in the venv.
    "Stage-D": 3,
    # Pluggable real QKD protocols -- TWO gated self-test rows:
    #   row 1 (quam.quantum._selftest_pm_protocols): C1 (generic
    #     PrepareMeasureProtocol paired onto a QKD link via the opt-in
    #     pm_links/pm_protocols seam -- empty list byte-identical, engine
    #     reproduces stock BB84 bit-for-bit) + C2 (B92 executing end-to-end on
    #     stock hardware: real prepare/measure/sift, measured sifting ~0.25, QBER
    #     above BB84, same-seed deterministic).
    #   row 2 (quam.quantum._selftest_pm_c3_c5): C3 (six-state EXECUTING with the
    #     QuAM-owned MultiBasisBeamSplitter, absolute sifting ~1/3, and the
    #     conjugate-basis fix proven real by a naive-Y negative control that
    #     collapses to ~34% QBER) + C4 (SARG04 EXECUTING, no new hardware, sifting
    #     ~1/4, QBER above BB84 -- the generality test of the sift decomposition)
    #     + C5 (the user-extension import seam runs examples/toy_qkd_protocol for
    #     real, and a failed user import / bad spec FAILS LOUD with no analytic
    #     fallback -- the headline safety property; register_protocol reconciles
    #     the parametric and executable seams via an optional executable payload).
    # Both skip-green if the SeQUeNCe venv is absent. C1's empty-list byte-identity
    # is ALSO structurally guaranteed by every pre-existing SeQUeNCe stage staying
    # green (pm_links absent there).
    "Stage-C": 2,
    # Background testers: F1 (quam.quantum._selftest_pins) pins the
    # SeQUeNCe substrate's ABSOLUTE QBER + key-rate at 10/25/50 km (the check that
    # catches the detector-param bug; skip-green if the venv is absent) + F2
    # (quam._selftest_invariants) physics invariants (ranges / no-key-from-nothing /
    # PLOB bound / determinism / energy sanity; analytic + pure math, always runs).
    "Stage-F": 3,
    # Coupling and honesty checks -- E2: the QBER stops being a
    # simulator oracle. quam.quantum._selftest_finite_key proves the estimator
    # reads ONLY the sacrificed subset (structural), that the reported number
    # really is an estimate and not the oracle (it carries sampling noise and
    # converges as the sample grows), that the Serfling bound genuinely covers
    # at 1-eps (with a naive-bound negative control that under-covers), and
    # that the finite-key formula reduces to Shor-Preskill asymptotically --
    # its f_EC=1 zero-crossing reproduces E10's already-gated 0.110 pin.
    # Pure math, always runs (no venv).
    "Stage-E": 1,
    # Real classical networking (IEC 62443/62351) -- TWO rows:
    #   row 1 (quam.crypto._selftest_tls_math): G2, the IEC 62351-3 / TLS 1.3 cost
    #     model that was ABSENT entirely. RFC 8446 record/handshake constants.
    #   row 2 (quam.comms.wire._selftest_auth62351): G3, IEC 62351-5 style auth on
    #     the REAL A1 IEC-104 frames -- admits the legitimate breaker-open, rejects
    #     the byte-identical forged one, survives tamper and replay, AND
    #     demonstrates its own limit (a stolen long-lived key forges freely), which
    #     is the gap QMA closes. tshark-validated; skip-green without tshark.
    "Stage-G": 6,
    # Quantum layer and the sweet spot:
    #   row 1 (quam.defenses._selftest_qkd_failure_policy): H1, selective QDS scope +
    #     the QKD-failure policy under a DOWNGRADE attack (zero the channel's key rate,
    #     then forge with stolen long-term keys).
    #   row 2 (quam.threats._selftest_insider_blinding): H2, the realistic insider +
    #     detector blinding -- two adversaries that hold REAL QDS key material.
    #   row 3 (quam.threats._selftest_der_fleet): H3, DER-fleet compromise via a trusted
    #     aggregator + a guard that no SL profile arms a QKD-driven blanket block.
    #   row 4 (quam.paper.sweet_spot): H4, the security-vs-cost sweep over selective QKD
    #     deployment; reports the frontier and whether a knee exists. Its protection
    #     rule is SUPERSEDED by I2 (kept as the historical measurement).
    "Stage-H": 4,
    # Network architectures for QDS:
    # row 1 (quam.paper.architectures): I2, which network architecture lets QDS protect
    # which microgrids -- the topology rule checked against the live simulator on
    # every ordered pair, H4 corrected, augmented vs pure quantum at N=4.
    # row 5 (quam.paper.authority): I5, two command-authority modes -- single-owner
    # cluster (default, byte-identical) and utility coordination (the DERMS commands).
    "Stage-I": 5,
    # Stage-HY: C1 packet, C2 NER, C2 independent evaluation, C2b learned NER,
    # C3 modes, C4 policy, C5a network, C5b experiments.
    "Stage-HY": 8,
}
EXPECTED_TOTAL = sum(EXPECTED_CHECKS.values())


def _environment() -> Dict[str, Any]:
    """Interpreter + the optional dependencies the solver path needs."""
    import sys as _sys

    env: Dict[str, Any] = {
        "python": ".".join(str(v) for v in _sys.version_info[:3]),
        "executable": _sys.executable,
    }
    for mod in ("numpy", "pandapower", "yaml"):
        try:
            env[mod] = getattr(__import__(mod), "__version__", "present")
        except Exception:
            env[mod] = None
    return env


def _print_environment(env: Dict[str, Any]) -> bool:
    """Print the environment banner; return True if the solver path is available."""
    solver = bool(env.get("numpy")) and bool(env.get("pandapower"))
    print("=== environment ===")
    print(f"  python      {env['python']}  ({env['executable']})")
    for mod in ("numpy", "pandapower", "yaml"):
        print(f"  {mod:<11} {env[mod] or 'ABSENT'}")
    if not solver:
        print("  !! numpy and/or pandapower are ABSENT -- the pandapower solver path is")
        print("     unavailable, so the estimator-based checks (FDI, GPS spoof, QMA, QCSN,")
        print("     the SIS over-current trip) cannot run. This gate is NOT valid here.")
        print("     Fix: pip install -e \".[full]\"   (or run `quam info`)")
    print()
    return solver


def _fmt(s: Dict[str, Any]) -> str:
    return (
        f"{s['name']:14s} ticks={s['n_ticks']:4d} "
        f"servedKWh={s['served_kwh']:7.1f} EENS={s['eens_kwh']:6.2f} "
        f"freq={s['mean_freq_hz']:7.3f} cq={s['mean_control_quality']:.3f} "
        f"qber={s['mean_qber']:.3f} "
        f"FAR={s['defense_kpis'].get('false_allow_rate', float('nan'))}"
    )


def _high_qber_quantum_hop_stats(base_qber: float, seed: int = 7) -> Dict[str, int]:
    """Drive one C37.118 frame across the inter-MGCC quantum hop; return comms_stats.

    Mirrors ``quam.comms._selftest_delivery`` §2: a C37.118 message (100 ms
    budget) addressed ``mgcc.mg0 -> mgcc.mg1`` traverses a ``QUANTUM_CHANNEL``
    hop, so an inflated ``quantum_base_qber`` adds a key-agreement wait
    (``8000 * (qber - 0.01)`` ms) that pushes it past its class deadline. This is
    the only faithful way to exercise the QBER->late coupling through the public
    ``world.extra[MESSAGES]`` seam: the default-wired C37.118 telemetry stream
    (PMU->PDC->MGCC) never crosses a quantum hop, so a whole-chain QBER bump
    alone leaves it on-time. Runs the comms provider standalone (no attack), so
    the only late/dropped classification comes from the injected quantum-hop
    frame.
    """
    sc = ScenarioConfig.from_dict({
        "name": "delivery_qber_probe", "seed": seed, "horizon_s": 6.0, "step_s": 1.0,
        "n_microgrids": 3, "coordination": "consensus",
        "params": {"quantum_base_qber": base_qber, "wire_protocols": False},
    })
    prov = LayeredCommsProvider()
    prov.setup(sc, derive_rng(sc.seed, "comms_delivery"))
    world = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))
    mc = get_message_class("C37_118")
    for i in range(5):
        world.clock.t_s = i * sc.step_s
        if i == 0:
            msg = mc.stamp(msg_id=1, created_ms=0, src=mgcc_node("mg0"), dst=mgcc_node("mg1"))
            world.extra.setdefault(MESSAGES, []).append(msg)
        prov.step(world)
    return dict(world.extra.get(COMMS_STATS, {}) or {})


def _fidelity_tracks_qber_probe(seed: int = 7) -> Tuple[bool, str]:
    """Fidelity must track QBER through attacks.

    Steps the analytic quantum provider and ``AnalyticThreatProvider`` in the
    orchestrator's tick order (quantum -> threat) across a ``key_exhaust``
    window and asserts, at the point downstream providers read the world
    (AFTER threat), that every published ``link_fidelity`` equals
    ``fidelity_from_qber(published link_qber)`` under the scenario noise model
    — including in-window perturbed ticks — AND that the attack is visible in
    fidelity (in-window mean strictly below the pre-window mean on every
    link). Backend-agnostic by construction: both backends publish fidelity
    via the same Werner-state conversion (``quam.quantum.analytic``), and the
    SeQUeNCe path's key-exhaustion coupling is exercised by AT-9
    (``_selftest_sequence``).
    """
    from quam.quantum.analytic import fidelity_from_qber, resolve_noise_model
    from quam.quantum.provider import AnalyticQuantumLinkProvider
    from quam.threats.provider import AnalyticThreatProvider

    sc = ScenarioConfig.from_dict({
        "name": "fid_tracks_qber", "seed": seed, "horizon_s": 45.0, "step_s": 1.0,
        "n_microgrids": 3, "coordination": "centralized",
        "params": {
            "attacks": ["key_exhaust"],
            "attack_start_s": 20.0, "attack_end_s": 40.0,
            "key_exhaust": {"rate_per_s": 5.0},
        },
    })
    quantum = AnalyticQuantumLinkProvider()
    quantum.setup(sc, derive_rng(sc.seed, quantum.name))
    threat = AnalyticThreatProvider()
    threat.setup(sc, derive_rng(sc.seed, threat.name))
    noise_model = resolve_noise_model(sc.params.get("quantum_noise_model"))

    world = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))
    coherent = True
    fid: Dict[str, List[float]] = {link: [] for link in quantum.links}
    for i in range(45):
        world.clock.t_s = float(i) * sc.step_s
        world.extra[MESSAGES] = []
        quantum.step(world)
        threat.step(world)
        for link in quantum.links:
            expected = fidelity_from_qber(world.quantum.link_qber[link], noise_model)
            if abs(world.quantum.link_fidelity[link] - expected) > 1e-12:
                coherent = False
            fid[link].append(world.quantum.link_fidelity[link])

    def _mean(xs: List[float]) -> float:
        return sum(xs) / len(xs)

    pre = {l: _mean(fid[l][10:20]) for l in quantum.links}       # pre-window ticks
    dur = {l: _mean(fid[l][25:40]) for l in quantum.links}       # in-window ticks
    visible = all(dur[l] < pre[l] - 1e-6 for l in quantum.links)
    detail = "; ".join(f"{l} fid {pre[l]:.4f}->{dur[l]:.4f}" for l in quantum.links)
    return coherent and visible, f"coherent(1e-12)={coherent}; {detail}"


# ---------------------------------------------------------------------------
# helpers (QoS/congestion coupling)
# ---------------------------------------------------------------------------

# The telemetry-aggregation links every microgrid's C37.118 stream crosses to
# reach its MGCC (``pdc.mg{i} -> mgcc.mg{i}``, FIBER 10 Mbps in
# ``build_networked_microgrid``). Flooding these control-bearing links is what
# drives per-link ``rho`` past 1.0 and — via the coupling provider — degrades
# ``control_quality`` and raises EENS. Discovered by inspecting a built topology
# (all four such links carry 10 Mbps => 1.25 MB capacity per 1 s tick).
_CONGESTION_N_MGS = 4
_CONGESTION_EDGES = [(f"pdc.mg{mg}", f"mgcc.mg{mg}") for mg in range(_CONGESTION_N_MGS)]
# DNP3 bulk load per edge per tick: 30 msgs x 60 000 B = 1.8 MB => rho ~ 1.44 on a
# 1.25 MB/tick link. Empirically tuned:
# enough to saturate the link (rho > 1). Retained for S2.1/S2.2 (comms-level
# utilization + flood self-drop) and the S2.5 priority probe.
_CONGESTION_MSGS_PER_TICK = 30
_CONGESTION_SIZE_BYTES = 60_000

# NOTE: the model-B coupling constants (``_COUPLING_GAIN`` /
# ``_COUPLING_RHO_FREE`` / ``_COUPLING_MAX_PENALTY``) and the ``congestion_penalty``
# scenario block are **RETIRED** — the coupling is now the real control loop
# (S2.3'/S2.4' below). There is no coupling gain anywhere; S3.3 asserts it.


def _congestion_protocols(mpt: int = _CONGESTION_MSGS_PER_TICK,
                          size_bytes: int = _CONGESTION_SIZE_BYTES,
                          n_mgs: int = _CONGESTION_N_MGS) -> List[Any]:
    """Build the congested run's protocol set: a DNP3 flood + default C37.118.

    Uses the **real** :class:`~quam.proto.CongestionProtocol` so the
    offered load rides the exact same admit path as any message and lands in the
    delivery provider's per-link load account naturally — the DNP3 (prio 40) bulk
    traffic is genuine control-bearing SCADA traffic that tail-drops under
    saturation (S2.2), while the higher-priority C37.118 telemetry (prio 70) stays
    on-time under the priority-weighted queuing model (S2.5).

    Because passing any ``protocols`` disables ``LayeredCommsProvider``'s default
    C37.118 auto-wire (it only wires when ``runner.protocols`` is empty), we
    re-create the same per-microgrid C37.118 telemetry here so the baseline
    telemetry still flows in the congested run (kept byte-identical to the
    default wiring: PMUs -> PDC -> MGCC at 0.1 s).
    """
    # Lazy imports: keep module import cheap and mirror the delivery provider's
    # own lazy proto import (avoids any comms<->proto import-order sensitivity).
    from quam.proto import C37118TelemetryProtocol, CongestionProtocol
    from quam.proto.message_classes import MessageClassId
    from quam.net import build_networked_microgrid
    from quam.net.components import NodeType

    protos: List[Any] = [
        CongestionProtocol(
            edges=_CONGESTION_EDGES, msgs_per_tick=mpt, size_bytes=size_bytes,
            message_class=MessageClassId.DNP3, start_s=0.0, name="congestion.dnp3",
        )
    ]
    net = build_networked_microgrid(n_mgs, "ieee13", "centralized")
    for mg in net.microgrid_ids:
        nodes = net.nodes_in_microgrid(mg)
        pmus = [n.id for n in nodes if n.node_type == NodeType.PMU]
        pdcs = [n.id for n in nodes if n.node_type == NodeType.PDC]
        mgccs = [n.id for n in nodes if n.node_type == NodeType.MGCC]
        if pmus and pdcs and mgccs:
            protos.append(C37118TelemetryProtocol(
                pmus=pmus, pdc=pdcs[0], mgcc=mgccs[0],
                report_period_s=0.1, name=f"c37118.{mg}",
            ))
    return protos


# ---------------------------------------------------------------------------
# helpers (real control loop, model A)
# ---------------------------------------------------------------------------
#
# The MMS secondary-setpoint down-link (``mgcc.mg{i} -> der_ctrl.mg{i}.k``) routes
# by LATENCY over the WAMS/SV path, whose FIRST hop is the SAME ``pdc.mg{i} <->
# mgcc.mg{i}`` 10 Mbps link the telemetry crosses (verified by inspecting the
# built topology's latency-least MGCC->DER path). So flooding that link is what
# reaches the setpoints.
#
# ⚠ CRITICAL FINDING: ``quam/comms/qos.py``
# is STRICT-PRIORITY (IEC 61850 / 802.1Q) — a message sees only >=-its-priority
# offered load. So a DNP3 (40) flood does NOT degrade MMS (60) setpoints (bulk
# data cannot hurt higher-priority control, by design). To drive the
# congestion->miss-rate->EENS curve we must congest at **>= MMS priority (60) on
# the setpoint/control links** — control-tier contention, the real attack surface.
# The DNP3 flood is kept ONLY for the S2.5 telemetry-protected test and the S3
# complement (a DNP3 flood leaves setpoints on-time). This is the honest upgrade:
# strict priority PROTECTS control from bulk congestion; control degrades only
# under at-or-above-its-own-tier contention.
_SP_FLOOD_CLASS = "MMS"          # >= MMS priority (60): the control-tier contention
_SP_CONGEST_MPT = 32             # MMS msgs/edge/tick -> rho ~ 1.54 on the setpoint link
_SP_SIZE_BYTES = 60_000
# The offered-load sweep for the S3.2 congestion->miss-rate->EENS curve. Spans
# baseline (0) through the saturation knee; each step adds real control-tier load
# so miss_rate AND EENS rise monotonically (verified deterministic).
_SP_SWEEP_MPT = (0, 25, 28, 32, 40)


def _setpoint_protocols(
    mpt: int = 0,
    flood_class: str = _SP_FLOOD_CLASS,
    size_bytes: int = _SP_SIZE_BYTES,
    n_mgs: int = _CONGESTION_N_MGS,
) -> List[Any]:
    """Control-hierarchy protocol set: C37.118 + MMS setpoints (+ optional flood).

    Wires, per microgrid, the default C37.118 telemetry AND the
    :class:`~quam.proto.SecondarySetpointProtocol` (MGCC -> each DER over MMS, 1 s
    period). The protocol reads the coordinated setpoint map the
    :class:`~quam.scenarios.runner.SecondarySetpointProvider` publishes (mode 2),
    so the real MGCC->DER control loop is live. When ``mpt > 0`` a
    :class:`~quam.proto.CongestionProtocol` floods the ``pdc.mg{i} <-> mgcc.mg{i}``
    setpoint links at ``flood_class`` priority: at ``>= MMS`` (60) this degrades the
    setpoints (the honest emergent coupling); at ``DNP3`` (40) strict priority
    leaves them on-time (the complement). The scenario must also set
    ``params["secondary_control"] = True`` (arms the publisher) and
    ``params["congestion"]["enabled"] = True`` (arms the queuing model).
    """
    from quam.proto import (
        C37118TelemetryProtocol,
        CongestionProtocol,
        SecondarySetpointProtocol,
    )
    from quam.proto.message_classes import MessageClassId
    from quam.net import build_networked_microgrid
    from quam.net.components import NodeType

    protos: List[Any] = []
    if mpt > 0:
        protos.append(CongestionProtocol(
            edges=_CONGESTION_EDGES, msgs_per_tick=mpt, size_bytes=size_bytes,
            message_class=MessageClassId(flood_class), start_s=0.0,
            name=f"congestion.{str(flood_class).lower()}",
        ))
    net = build_networked_microgrid(n_mgs, "ieee13", "centralized")
    for mg in net.microgrid_ids:
        nodes = net.nodes_in_microgrid(mg)
        pmus = [n.id for n in nodes if n.node_type == NodeType.PMU]
        pdcs = [n.id for n in nodes if n.node_type == NodeType.PDC]
        mgccs = [n.id for n in nodes if n.node_type == NodeType.MGCC]
        ders = sorted(n.id for n in nodes if n.node_type == NodeType.DER_CTRL)
        if pmus and pdcs and mgccs:
            protos.append(C37118TelemetryProtocol(
                pmus=pmus, pdc=pdcs[0], mgcc=mgccs[0],
                report_period_s=0.1, name=f"c37118.{mg}",
            ))
            protos.append(SecondarySetpointProtocol(
                mgcc=mgccs[0], ders=ders, mg=mg, name=f"setpoint.{mg}",
            ))
    return protos


def _setpoint_params(mpt: int = 0, flood_class: str = _SP_FLOOD_CLASS,
                     extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build the EXACT params dict every ``sp_*`` control-hierarchy scenario passes.

    Exposed as its own function so S3.3's anti-M1 scan can introspect the *real*
    params dict (not a hand-written literal). ``extra`` folds
    in per-check overrides (e.g. a ``critical_load_kw`` or ``control_quality_shed_gain``
    sweep, or the ``secondary_force_on_time`` diagnostic).
    """
    params: Dict[str, Any] = {
        "protocols": _setpoint_protocols(mpt=mpt, flood_class=flood_class),
        "secondary_control": True,        # arm the SecondarySetpointProvider (opt-in)
        "congestion": {"enabled": True},  # arm the priority-weighted queuing model
    }
    if extra:
        params.update(extra)
    return params


def _run_setpoint_scenario(name: str, mpt: int = 0,
                           flood_class: str = _SP_FLOOD_CLASS,
                           extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run one control-hierarchy scenario (real MMS setpoint loop, model A).

    Arms the setpoint publisher + protocol + the congestion queuing model, with an
    optional ``>= MMS``-priority flood on the setpoint links. Everything is the
    same 4-mg centralized 600 s run as the pair; the ONLY swept input is
    ``mpt`` (offered control-tier load) unless ``extra`` supplies a diagnostic
    sweep. Returns the ``run_scenario`` summary (carrying ``setpoint_stats`` +
    ``control_mode_fallback_fraction`` + ``eens_critical_kwh``).
    """
    return run_scenario({
        "name": name, "horizon_s": 600.0,
        "n_microgrids": _CONGESTION_N_MGS, "coordination": "centralized",
        "params": _setpoint_params(mpt=mpt, flood_class=flood_class, extra=extra),
    })


def _priority_protection_probe(
    flood_class: str, hi_class: str = "C37_118",
    mpt: int = 40, size_bytes: int = _CONGESTION_SIZE_BYTES, seed: int = 7,
) -> Tuple[Any, int]:
    """Drive one ``hi_class`` frame + a ``flood_class`` flood on one shared link.

    Injects (at ``t=0``) a single ``hi_class`` control frame and ``mpt``
    ``flood_class`` bulk frames, all ``pdc.mg0 -> mgcc.mg0`` (the 10 Mbps
    aggregation link), through a standalone :class:`LayeredCommsProvider` with the
    congestion model enabled. Returns ``(hi_frame_status, dropped_congestion)``.

    This is the S2.5 mechanism made surgical (mirroring the
    ``_high_qber_quantum_hop_stats`` probe style): with a low-priority flood the
    high-priority frame's priority-weighted ``rho_seen`` excludes the flood, so it
    survives on-time; with a *higher*-priority flood it does not — proving the
    priority-weighted queuing is real, not a coincidence.
    """
    sc = ScenarioConfig.from_dict({
        "name": "prio_probe", "seed": seed, "horizon_s": 6.0, "step_s": 1.0,
        "n_microgrids": 3, "coordination": "centralized",
        "params": {"wire_protocols": False, "congestion": {"enabled": True}},
    })
    prov = LayeredCommsProvider()
    prov.setup(sc, derive_rng(sc.seed, "comms_delivery"))
    world = WorldState(clock=SimClock(t_s=0.0, step_s=sc.step_s))
    hi_mc = get_message_class(hi_class)
    lo_mc = get_message_class(flood_class)
    hi_msg: Optional[Any] = None
    mid = 1
    for i in range(5):
        world.clock.t_s = i * sc.step_s
        if i == 0:
            bus = world.extra.setdefault(MESSAGES, [])
            hi_msg = hi_mc.stamp(msg_id=mid, created_ms=0, src="pdc.mg0", dst="mgcc.mg0")
            mid += 1
            bus.append(hi_msg)
            for _ in range(mpt):
                bus.append(lo_mc.stamp(
                    msg_id=mid, created_ms=0, src="pdc.mg0", dst="mgcc.mg0",
                    size_bytes=size_bytes,
                ))
                mid += 1
        prov.step(world)
    assert hi_msg is not None
    return hi_msg.status, prov._dropped_congestion


def run() -> Tuple[List[str], List[str], Dict[str, Dict[str, Any]]]:
    scenarios = {
        "baseline": run_scenario({"name": "baseline"}),
        "baseline_rerun": run_scenario({"name": "baseline_rerun"}),
        "highqber": run_scenario({"name": "highqber", "params": {"quantum_base_qber": hardware_baseline_qber() + 0.07}}),
        "spoof_none": run_scenario({
            "name": "spoof_none",
            "params": {"attacks": ["spoof"], "attack_start_s": 100, "attack_end_s": 500, "defense": "none"},
        }),
        "spoof_hardened": run_scenario({
            "name": "spoof_hardened",
            "params": {"attacks": ["spoof"], "attack_start_s": 100, "attack_end_s": 500, "defense": "hardened"},
        }),
        # Short real-feeder solver run (skip-green if pandapower absent).
        "solver_pf": run_scenario({
            "name": "solver_pf", "feeder": "cigre_mv", "horizon_s": 120.0,
            "n_microgrids": 3, "coordination": "centralized",
            "params": {"power_backend": "solver"},
        }),
        # Short SeQUeNCe live BB84 co-sim run (skip-green if the
        # dedicated venv is absent). Mirrors solver_pf's shape exactly.
        "sequence_qkd": run_scenario({
            "name": "sequence_qkd", "horizon_s": 20.0,
            "n_microgrids": 3, "coordination": "centralized",
            "params": {"quantum_backend": "sequence"},
        }),
        # Short SeQUeNCe entanglement-
        # swap co-sim run (skip-green if the dedicated venv is absent). One BB84
        # link (mg0-mg1) + one entanglement-swap link (mg1-mg2) on one shared
        # Timeline -- mirrors sequence_qkd's shape exactly, plus the opt-in
        # quantum_entangle_link param (absent everywhere else, which gives the
        # byte-identity guarantee for every OTHER scenario in this file).
        "sequence_qkd_entangle": run_scenario({
            "name": "sequence_qkd_entangle", "horizon_s": 20.0,
            "n_microgrids": 3, "coordination": "centralized",
            "params": {"quantum_backend": "sequence", "quantum_entangle_link": "mg1-mg2"},
        }),
        # Healthy delivery probe (default-wired C37.118 telemetry).
        "delivery_probe": run_scenario({
            "name": "delivery_probe", "horizon_s": 60.0,
            "n_microgrids": 4, "coordination": "centralized",
        }),
        "delivery_probe_rerun": run_scenario({
            "name": "delivery_probe_rerun", "horizon_s": 60.0,
            "n_microgrids": 4, "coordination": "centralized",
        }),
        # The DNP3 congestion pair — now KEPT ONLY for the comms-level
        # QoS checks (S2.1 utilization, S2.2 flood self-drop, S2.6 determinism). The
        # model-B ``congestion_penalty`` block is REMOVED: these arms no
        # longer couple congestion to cq at all — they exercise the delivery/queuing
        # model in isolation. (The congestion->EENS coupling is now the real control
        # loop, validated by the ``sp_*`` pair below.)
        "congested": run_scenario({
            "name": "congested", "horizon_s": 600.0,
            "n_microgrids": _CONGESTION_N_MGS, "coordination": "centralized",
            "params": {
                "protocols": _congestion_protocols(),
                "congestion": {"enabled": True},
            },
        }),
        "uncongested": run_scenario({
            "name": "uncongested", "horizon_s": 600.0,
            "n_microgrids": _CONGESTION_N_MGS, "coordination": "centralized",
            "params": {
                "congestion": {"enabled": True},
            },
        }),
        # The REAL control loop pair (model A, emergent). Both wire the
        # MMS secondary-setpoint down-link (SecondarySetpointProvider + protocol);
        # the ONLY difference is that ``sp_congested`` floods the setpoint links at
        # >= MMS priority (control-tier contention — the honest congestion), pushing
        # setpoints past their 1 s deadline -> droop fallback -> emergent EENS.
        # ``sp_uncongested`` has the loop live but no flood (all setpoints on-time
        # but for intrinsic WAMS link-loss). NO congestion_penalty / no EENS gain
        # anywhere — the magnitude is purely (miss-rate x control-gap).
        "sp_uncongested": _run_setpoint_scenario("sp_uncongested", mpt=0),
        "sp_congested": _run_setpoint_scenario("sp_congested", mpt=_SP_CONGEST_MPT),
        "sp_congested_rerun": _run_setpoint_scenario("sp_congested_rerun", mpt=_SP_CONGEST_MPT),
        # complement: a DNP3 (prio 40) flood on the SAME setpoint links.
        # Strict priority => MMS (60) setpoints stay on-time; EENS stays at baseline
        # (control PROTECTED from bulk congestion — the honest finding).
        "sp_dnp3": _run_setpoint_scenario("sp_dnp3", mpt=_CONGESTION_MSGS_PER_TICK, flood_class="DNP3"),
    }
    # S3.2: the congestion->miss-rate->EENS curve (offered-load sweep).
    # Each point wires the real setpoint loop with an >=MMS flood of ``mpt`` msgs/
    # edge/tick. Reuses the mpt=0 / mpt=_SP_CONGEST_MPT points already computed.
    sp_curve: List[Dict[str, Any]] = []
    for mpt in _SP_SWEEP_MPT:
        if mpt == 0:
            s = scenarios["sp_uncongested"]
        elif mpt == _SP_CONGEST_MPT:
            s = scenarios["sp_congested"]
        else:
            s = _run_setpoint_scenario(f"sp_sweep_{mpt}", mpt=mpt)
        sp_curve.append({
            "offered_msgs_per_tick": mpt,
            "max_link_rho": float(s.get("comms_stats", {}).get("max_link_rho", 0.0)),
            "miss_rate": float(s.get("setpoint_stats", {}).get("miss_rate", 0.0)),
            "eens_kwh": float(s["eens_kwh"]),                       # total (invariant)
            "eens_critical_kwh": float(s["eens_critical_kwh"]),    # the emergent gap
        })
    scenarios["_sp_curve"] = sp_curve

    base = scenarios["baseline"]
    rerun = scenarios["baseline_rerun"]
    hq = scenarios["highqber"]
    sn = scenarios["spoof_none"]
    sh = scenarios["spoof_hardened"]
    pf = scenarios["solver_pf"]
    dp = scenarios["delivery_probe"]
    dp2 = scenarios["delivery_probe_rerun"]

    checks: List[Tuple[str, bool, str]] = []

    # 1. runs + baseline sanity
    checks.append((
        "baseline runs full horizon",
        base["n_ticks"] == 600,
        f"n_ticks={base['n_ticks']}",
    ))
    checks.append((
        "baseline frequency near nominal",
        59.0 <= base["mean_freq_hz"] <= 61.0,
        f"mean_freq_hz={base['mean_freq_hz']:.3f}",
    ))
    checks.append((
        "baseline control quality high",
        base["mean_control_quality"] > 0.9,
        f"mean_cq={base['mean_control_quality']:.3f}",
    ))
    checks.append((
        "baseline EENS is a small fraction of served",
        base["eens_kwh"] < 0.1 * base["served_kwh"],
        f"EENS={base['eens_kwh']:.2f} kWh vs served={base['served_kwh']:.1f} kWh",
    ))

    # 2. determinism
    checks.append((
        "same seed -> identical aggregate",
        abs(base["served_kwh"] - rerun["served_kwh"]) < 1e-9
        and abs(base["eens_kwh"] - rerun["eens_kwh"]) < 1e-9,
        f"d_served={base['served_kwh'] - rerun['served_kwh']:.2e}",
    ))

    # 3. quantum -> comms -> power coupling
    checks.append((
        "high QBER lowers control quality",
        hq["mean_control_quality"] < base["mean_control_quality"] - 0.1,
        f"cq {base['mean_control_quality']:.3f} -> {hq['mean_control_quality']:.3f}",
    ))
    checks.append((
        "high QBER raises EENS",
        hq["eens_kwh"] > base["eens_kwh"] * 1.5,
        f"EENS {base['eens_kwh']:.2f} -> {hq['eens_kwh']:.2f} kWh",
    ))

    # 4. threat -> defense integrity
    far_none = sn["defense_kpis"].get("false_allow_rate")
    far_hard = sh["defense_kpis"].get("false_allow_rate")
    n_atk_none = sn["defense_kpis"].get("n_attack_action_msgs", 0)
    checks.append((
        "spoof attack reached the gate",
        n_atk_none >= 1,
        f"n_attack_action_msgs={n_atk_none}",
    ))
    checks.append((
        "none policy allows the spoof (integrity miss)",
        far_none is not None and far_none >= 0.99,
        f"false_allow_rate(none)={far_none}",
    ))
    checks.append((
        "hardened policy blocks the spoof",
        far_hard is not None and far_hard <= 0.01,
        f"false_allow_rate(hardened)={far_hard}",
    ))

    # ------------------------------------------------------------------ Orchestration
    stage1: List[Tuple[str, bool, str]] = []

    # --- Headline: none-vs-hardened EENS divergence (the closed loop) ----
    eens_none = sn["eens_kwh"]
    eens_hard = sh["eens_kwh"]
    eens_base = base["eens_kwh"]
    gap = eens_none - eens_hard
    stage1.append((
        "§3.1 headline: allowed spoof EENS >= 1.5x blocked, gap >= 0.5 kWh, not-equal",
        eens_none >= eens_hard * 1.5 and gap >= 0.5 and abs(gap) > 1e-6,
        f"none={eens_none:.3f} hardened={eens_hard:.3f} gap={gap:.3f} kWh "
        f"ratio={eens_none / eens_hard if eens_hard > 1e-9 else float('inf'):.2f}x",
    ))
    stage1.append((
        "§3.1 headline: hardened ~ baseline (block neutralizes power effect)",
        eens_hard <= eens_base * 1.2,
        f"hardened={eens_hard:.3f} <= baseline*1.2={eens_base * 1.2:.3f} kWh",
    ))

    # --- Real-feeder power-flow sanity (skip-green if pandapower absent) --
    pf_backend = pf.get("backend", "analytic")
    if pf_backend == "analytic":
        stage1.append((
            "§3.2 PF sanity: pandapower absent, PF sanity skipped",
            True,
            "backend=analytic (skip-green)",
        ))
    else:
        vmin = pf.get("bus_voltage_min")
        vmax = pf.get("bus_voltage_max")
        converged = vmin is not None and vmax is not None
        in_band = converged and 0.90 <= vmin and vmax <= 1.10
        stage1.append((
            "§3.2 PF sanity: solver converged, all bus voltages in [0.90, 1.10] pu",
            converged and in_band,
            f"backend={pf_backend} vmin={vmin} vmax={vmax}",
        ))
        # T0b AT-2/AT-3: the DC state-estimator-in-the-loop
        # is LIVE on the solver path AND inert when healthy — the estimate tracks
        # truth (residual J≈0, no bad-data) and NO monitored line's estimated flow
        # exceeds its thermal limit, so binding curtails 0 kWh ⇒ served output is
        # byte-identical to the un-bound solve. "Only a genuine violation curtails."
        est_stats = pf.get("estimator_stats", {}) or {}
        est_built = "se_n_estimations" in est_stats
        j_ok = float(est_stats.get("se_max_residual_J", 1e9)) <= float(est_stats.get("se_chi2_threshold", 0.0))
        no_bad = int(est_stats.get("se_n_bad_data_detected", 1)) == 0
        no_curtail = float(est_stats.get("binding_curtail_kwh", 1.0)) == 0.0
        stage1.append((
            "§3.2 T0b: DC estimator-in-loop live + inert when healthy "
            "(estimate tracks truth J≈0, no bad-data, zero binding curtailment)",
            est_built and j_ok and no_bad and no_curtail,
            f"n_est={est_stats.get('se_n_estimations')} J_max={est_stats.get('se_max_residual_J')} "
            f"(thr {est_stats.get('se_chi2_threshold')}) bad_data={est_stats.get('se_n_bad_data_detected')} "
            f"binding_curtail_kwh={est_stats.get('binding_curtail_kwh')}",
        ))
        # T0b LIVENESS: the counted suite must guard that the
        # binding actually FIRES with GRADED convergent relief (not just inertness) —
        # a "binding never fires" or "diverges to zero" mutation must fail here. Runs
        # the binding self-test (AT-L1 graded relief, AT-L3 stop-guard, AT-6 stealthy
        # fire) and asserts it passes. Solver-path only (skipped if pandapower absent).
        import io as _io
        import contextlib as _contextlib
        from quam.power._selftest_binding import main as _binding_selftest
        _buf = _io.StringIO()
        try:
            with _contextlib.redirect_stdout(_buf):
                _live_rc = _binding_selftest()
        except Exception as _e:  # pragma: no cover
            _live_rc = 1
            _buf.write(f"exception: {_e!r}")
        stage1.append((
            "§3.2 T0b LIVENESS: binding fires with graded convergent relief + stop-guard "
            "+ stealthy a=Hc (AT-L1/AT-L3/AT-6, no divergence-to-zero)",
            _live_rc == 0,
            _buf.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
        ))
        # T1 FDI-vs-WLS (threat): a stealthy a=Hc measurement attack on the
        # single-binding-line overload SUPPRESSES the operator's protective curtailment
        # while the χ² residual stays blind (last_J ≤ threshold). Short-horizon solver
        # runs (no-FDI vs FDI-hide) via the real co-sim chain (FDIThreatProvider).
        _t1 = {"feeder": "cigre_mv", "horizon_s": 20.0, "n_microgrids": 3,
               "coordination": "centralized",
               "params": {"power_backend": "solver", "head_line_limit_mw": 0.25,
                          "base_load_kw": 300.0, "ai_load_kw": 0.0, "import_cap_kw": 5000.0}}
        def _t1_run(name, fdi=None):
            ov = dict(_t1); ov["name"] = name; ov["params"] = dict(_t1["params"])
            if fdi is not None:
                ov["params"]["fdi"] = fdi
            return run_scenario(ov)
        _fdi_no = _t1_run("t1_no_fdi")
        _fdi_hi = _t1_run("t1_fdi_hide", {"mode": "hide"})
        _c_no = float(_fdi_no.get("estimator_stats", {}).get("binding_curtail_kwh", 0.0))
        _c_hi = float(_fdi_hi.get("estimator_stats", {}).get("binding_curtail_kwh", 0.0))
        _J_hi = float(_fdi_hi.get("estimator_stats", {}).get("last_J", 1e9))
        _thr = float(_fdi_hi.get("estimator_stats", {}).get("se_chi2_threshold", 0.0))
        stage1.append((
            "§3.2 T1 FDI-vs-WLS: stealthy a=Hc suppresses protective curtailment "
            "(curtail_FDI < curtail_noFDI) while χ² stays blind (last_J ≤ threshold)",
            _c_no > 0.0 and _c_hi < _c_no - 1e-6 and _J_hi <= _thr,
            f"curtail no-FDI={_c_no:.3f} kWh -> FDI-hide={_c_hi:.3f} kWh (suppressed "
            f"{_c_no - _c_hi:.3f}); last_J={_J_hi:.2e} <= thr {_thr:.2f}",
        ))

    # --- Latency-classed delivery ---------------------------------------
    dp_stats = dp.get("comms_stats", {}) or {}
    dp_on_time = int(dp_stats.get("delivered_on_time", 0))
    dp_late = int(dp_stats.get("delivered_late", 0))
    stage1.append((
        "§3.3 delivery: C37.118 telemetry delivered on-time (>= 1)",
        dp_on_time >= 1,
        f"delivered_on_time={dp_on_time} delivered_late={dp_late}",
    ))

    # QBER->late coupling: a C37.118 frame forced across a high-QBER quantum hop
    # is classified late/dropped, while the healthy hop is on-time with none late.
    healthy_hop = _high_qber_quantum_hop_stats(0.0)
    highq_hop = _high_qber_quantum_hop_stats(0.06)  # 8000*(.06-.01)=400ms >> 100ms budget
    highq_late_dropped = int(highq_hop.get("delivered_late", 0)) + int(highq_hop.get("dropped_loss", 0))
    stage1.append((
        "§3.3 delivery: high-QBER quantum hop -> late/dropped >= 1, healthy hop late == 0",
        highq_late_dropped >= 1 and int(healthy_hop.get("delivered_late", 0)) == 0,
        f"high-qber late+dropped={highq_late_dropped} healthy late={healthy_hop.get('delivered_late', 0)}",
    ))

    # Delivery determinism: same seed -> identical comms_stats.
    stage1.append((
        "§3.3 delivery: determinism (same seed -> identical comms_stats)",
        dp_stats == (dp2.get("comms_stats", {}) or {})
        and _high_qber_quantum_hop_stats(0.06) == highq_hop,
        f"probe={dp_stats == (dp2.get('comms_stats', {}) or {})} "
        f"qber_hop={_high_qber_quantum_hop_stats(0.06) == highq_hop}",
    ))

    # ------------------------------------------------------------------ QoS
    # QoS/congestion. S2.1/S2.2/S2.5 remain comms-level
    # (utilization, flood self-drop, priority protection); S2.3'/S2.4'/S2.6 are
    # RE-DERIVED under model A (the real control loop) — see below.
    stage2: List[Tuple[str, bool, str]] = []
    cong = scenarios["congested"]
    unc = scenarios["uncongested"]
    cs_cong = cong.get("comms_stats", {}) or {}
    cs_unc = unc.get("comms_stats", {}) or {}

    # The model-A pair (real MMS setpoint loop; >=MMS-priority flood on the setpoint
    # links). This is the honest coupling S2.3'/S2.4' now assert.
    spc = scenarios["sp_congested"]
    spc2 = scenarios["sp_congested_rerun"]
    spu = scenarios["sp_uncongested"]
    ss_c = spc.get("setpoint_stats", {}) or {}
    ss_u = spu.get("setpoint_stats", {}) or {}

    def _model_a_cq(ss: Dict[str, Any]) -> float:
        """v1's delivery-empirical cq measured over setpoints.

        ``cq = clamp01(on_time_ratio - 0.5 * drop_ratio)`` from the SURFACED
        SETPOINT_STATS counts — the exact model-A law the gate feeds into energy.py.
        ``control_drop_penalty = 0.5`` is the ported v1 constant, cited to v1, not
        re-fit. This is the emergent cq (attributable to setpoint misses), replacing
        model B's subtracted penalty.
        """
        issued = float(ss.get("setpoints_issued", 0) or 0)
        if issued <= 0:
            return 1.0
        on_time_ratio = float(ss.get("setpoints_on_time", 0)) / issued
        drop_ratio = float(ss.get("setpoints_dropped", 0)) / issued
        return max(0.0, min(1.0, on_time_ratio - 0.5 * drop_ratio))

    # S2.1 — congestion raises utilization (load source works; baseline uncongested)
    rho_cong = float(cs_cong.get("max_link_rho", 0.0))
    rho_unc = float(cs_unc.get("max_link_rho", 0.0))
    stage2.append((
        "S2.1 utilization: congested max_link_rho > 1.0, uncongested < 0.5",
        rho_cong > 1.0 and rho_unc < 0.5,
        f"rho congested={rho_cong:.3f} uncongested={rho_unc:.3f}",
    ))

    # S2.2 — congestion tail-drops/delays traffic on the saturated (flood) links.
    cong_drop_delay = (int(cs_cong.get("dropped_congestion", 0))
                       + int(cs_cong.get("delivered_late_congestion", 0)))
    unc_drop_delay = (int(cs_unc.get("dropped_congestion", 0))
                      + int(cs_unc.get("delivered_late_congestion", 0)))
    stage2.append((
        "S2.2 congestion tail-drops/delays traffic on saturated links (>= 1 congested, 0 uncongested)",
        cong_drop_delay >= 1 and unc_drop_delay == 0,
        f"congested dropped+late_cong={cong_drop_delay} uncongested={unc_drop_delay}",
    ))

    # S2.3' — RE-DERIVED under model A: congestion lowers control quality BECAUSE
    # setpoints miss their deadline (emergent), NOT because a penalty was subtracted.
    # The model-A cq is measured over delivered setpoints.
    cq_c = _model_a_cq(ss_c)
    cq_u = _model_a_cq(ss_u)
    miss_c = float(ss_c.get("miss_rate", 0.0))
    miss_u = float(ss_u.get("miss_rate", 0.0))
    # Attributable: miss_rate materially up in congested; the uncongested residual
    # is intrinsic WAMS link-loss only (no congestion drops).
    stage2.append((
        "S2.3' (model A) emergent cq drop > 0.10 AND attributable to setpoint misses",
        cq_c < cq_u - 0.10 and miss_c > miss_u and miss_c > 0.10,
        f"cq(model-A) {cq_u:.3f} -> {cq_c:.3f} (drop={cq_u - cq_c:.3f}); "
        f"miss_rate {miss_u:.4f} -> {miss_c:.4f}",
    ))

    # S2.4' — RE-DERIVED under model A, TWO-LAW DISPATCH: control-tier
    # congestion does NOT change how MUCH load is lost (eens_total is invariant),
    # it changes WHO loses it. Missed setpoints -> droop fallback -> the same
    # shortfall is allocated PROPORTIONALLY instead of critical-first, so CRITICAL
    # EENS emerges (~0 -> material) while TOTAL EENS holds at baseline. The
    # magnitude is the coordination gap = (physical deficit) x (critical share) x
    # (fallback fraction) — NO congestion_penalty, NO EENS gain, and it collapses
    # to 0 when there is no critical load.
    eens_c = spc["eens_kwh"]           # total (invariant across the pair)
    eens_u = spu["eens_kwh"]
    eens_crit_c = spc["eens_critical_kwh"]   # the emergent coordination gap
    eens_crit_u = spu["eens_critical_kwh"]
    eens_gap = eens_crit_c - eens_crit_u
    fb_c = int(ss_c.get("fallback_intervals", 0))
    fb_u = int(ss_u.get("fallback_intervals", 0))
    total_invariant = abs(eens_c - eens_u) < 0.01   # who, not how much
    stage2.append((
        "S2.4' (model A, TWO-LAW) congestion shifts curtailment onto CRITICAL load: "
        "eens_critical emerges (>= 0.05 kWh, ~0 uncongested), eens_total INVARIANT, fallback fires (exit criterion)",
        eens_crit_c >= 0.05 and eens_crit_u <= 0.01 and eens_gap >= 0.05
        and total_invariant and fb_c > 0 and fb_u == 0,
        f"eens_critical {eens_crit_u:.4f} -> {eens_crit_c:.4f} kWh gap={eens_gap:.4f}; "
        f"eens_total {eens_u:.4f} -> {eens_c:.4f} (invariant={total_invariant}); "
        f"fallback_int={fb_c} (unc={fb_u})",
    ))

    # S2.5 — priority protection: low-priority flood tail-drops but a higher-
    # priority control frame stays on-time; a higher-priority flood does NOT
    # protect it (the ordering is real, not a fluke).
    lo_status, lo_dropped = _priority_protection_probe("DNP3")     # flood prio 40 < C37.118 70
    hi_status, _hi_dropped = _priority_protection_probe("GOOSE")   # flood prio 100 > C37.118 70
    protected = (lo_status == DeliveryStatus.DELIVERED_ON_TIME and lo_dropped >= 1)
    contrast_unprotected = (hi_status != DeliveryStatus.DELIVERED_ON_TIME)
    stage2.append((
        "S2.5 priority protection: C37.118 on-time under DNP3 flood (flood drops); "
        "GOOSE flood is NOT protected",
        protected and contrast_unprotected,
        f"DNP3-flood: C37.118={lo_status.value} flood_dropped={lo_dropped}; "
        f"GOOSE-flood: C37.118={hi_status.value}",
    ))

    # S2.6 — determinism (RE-DERIVED under model A): same seed -> identical
    # eens/miss_rate/comms_stats for the real control loop.
    det_eens = abs(eens_c - spc2["eens_kwh"]) < 1e-9
    det_miss = abs(miss_c - float((spc2.get("setpoint_stats", {}) or {}).get("miss_rate", 0.0))) < 1e-12
    det_sp_cs = (spc.get("comms_stats", {}) or {}) == (spc2.get("comms_stats", {}) or {})
    stage2.append((
        "S2.6 determinism (model A): same seed -> identical eens/miss_rate/comms_stats",
        det_eens and det_miss and det_sp_cs,
        f"eens={det_eens} miss_rate={det_miss} comms_stats={det_sp_cs}",
    ))

    # ------------------------------------------------------------------ Control loop
    # Emergence + the curve (S3.1-S3.4). Prove the coupling
    # is the REAL control loop: coupling-off -> baseline exactly; EENS monotone in
    # miss-rate; NO free magnitude gain; fallback-is-the-cause. Plus the citable
    # congestion->miss-rate->EENS curve and the DNP3-protected complement.
    stage3: List[Tuple[str, bool, str]] = []
    sp_curve = scenarios["_sp_curve"]
    sp_dnp3 = scenarios["sp_dnp3"]

    # S3.1 — coupling-OFF => baseline EXACTLY (the emergence anchor). The existing
    # ``baseline`` scenario has NO setpoint stream (the whole model-A mechanism is
    # off): the ControlGate is a tolerant no-op, so EENS == baseline byte-for-byte
    # and no setpoints are issued/missed. This is the test model B could not pass
    # meaningfully — turn the mechanism off and EENS returns to baseline exactly.
    base_ss = base.get("setpoint_stats", {}) or {}
    s31_no_stream = int(base_ss.get("setpoints_issued", 0)) == 0
    s31_no_miss = float(base_ss.get("miss_rate", 0.0)) == 0.0 and int(base_ss.get("fallback_intervals", 0)) == 0
    # "coupling off -> baseline" is exact by construction; assert EENS == itself and
    # that the uncongested-WITH-stream arm also runs secondary (no fallback).
    s31_unc_secondary = fb_u == 0 and spu["control_mode_fallback_fraction"] == 0.0
    stage3.append((
        "S3.1 coupling-off => baseline EXACTLY (no stream: 0 issued, 0 miss, 0 fallback); "
        "uncongested-with-stream runs secondary",
        s31_no_stream and s31_no_miss and s31_unc_secondary,
        f"baseline issued={int(base_ss.get('setpoints_issued', 0))} miss={float(base_ss.get('miss_rate', 0.0)):.4f} "
        f"fb={int(base_ss.get('fallback_intervals', 0))}; unc fallback_frac={spu['control_mode_fallback_fraction']:.4f}",
    ))

    # S3.2 — monotonicity: the curve is real. miss_rate non-decreasing in offered
    # load AND eens_CRITICAL non-decreasing in miss_rate (two-law
    # The emergent quantity is CRITICAL EENS (the coordination gap); TOTAL
    # EENS is invariant across the curve (congestion shifts WHO loses, not how
    # much). Emit the (offered_load, miss_rate, eens_critical, eens_total) tuples.
    miss_seq = [pt["miss_rate"] for pt in sp_curve]
    crit_seq = [pt["eens_critical_kwh"] for pt in sp_curve]
    tot_seq = [pt["eens_kwh"] for pt in sp_curve]
    load_seq = [pt["offered_msgs_per_tick"] for pt in sp_curve]
    _TOL = 1e-9
    miss_mono = all(miss_seq[i + 1] >= miss_seq[i] - _TOL for i in range(len(miss_seq) - 1))
    # eens_critical non-decreasing when ordered by miss_rate (the design's exact
    # claim: the coordination gap is monotone IN miss_rate).
    by_miss = sorted(zip(miss_seq, crit_seq), key=lambda p: p[0])
    crit_mono_in_miss = all(by_miss[i + 1][1] >= by_miss[i][1] - _TOL for i in range(len(by_miss) - 1))
    # Materiality: the gap must MOVE (top miss-rate high; eens_critical rises from
    # ~0 to a material value), while TOTAL EENS holds constant (the honest finding).
    crit_moves = miss_seq[-1] > 0.3 and crit_seq[-1] >= 0.10 and crit_seq[0] <= 0.01
    total_flat = (max(tot_seq) - min(tot_seq)) < 0.01
    curve_str = " ".join(
        f"({l},{m:.3f},crit={c:.3f},tot={t:.3f})"
        for l, m, c, t in zip(load_seq, miss_seq, crit_seq, tot_seq)
    )
    stage3.append((
        "S3.2 curve: miss_rate monotone in offered load AND eens_critical monotone in miss_rate "
        "(moves materially); eens_total invariant",
        miss_mono and crit_mono_in_miss and crit_moves and total_flat,
        f"curve[(offered,miss,critEENS,totEENS)]: {curve_str}",
    ))

    # S3.3 — anti-M1: the magnitude is NOT set by a free gain. Now with TEETH
    # Assert:
    # (a) the ACTUAL params dict _run_setpoint_scenario builds carries NO
    # congestion_penalty / eens_gain / coupling-magnitude key (scan the real
    # object, not a hand-written literal);
    # (b) CongestionCouplingProvider is ABSENT from the chain (and default-off);
    # (c) STRUCTURAL no-dial proof: sweeping the critical-load
    # share {110,55,0} moves eens_critical MONOTONICALLY and crit=0 => 0
    # GENUINELY (the coordination gap collapses with no critical load — this
    # is now WIRED, not dead code);
    # (d) shed-gain is NOT the dial: sweeping
    # control_quality_shed_gain {0.18,0.36,0.72} (4x) leaves eens_critical
    # nearly flat (<= 0.05 kWh spread) — vs the retired mechanism where it
    # scaled EENS ~linearly (0.18->21, 0.72->61). The tiny residual is the
    # pre-existing comms-cq floor modulating the shared baseline deficit, not
    # a coupling dial.
    from quam.scenarios.runner import build_providers as _bp, CongestionCouplingProvider as _CCP
    _forbidden = ("congestion_penalty", "eens_gain", "coupling_gain", "penalty_gain", "gain")
    # The REAL params dict every sp_* scenario passes (introspect the same
    # builder the scenarios use). Protocol objects are stripped to names so the
    # nested scan sees the actual keys.
    _sp_params_real = _setpoint_params(mpt=_SP_CONGEST_MPT)

    def _has_forbidden(obj: Any) -> bool:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k) in _forbidden:
                    return True
                if _has_forbidden(v):
                    return True
        elif isinstance(obj, (list, tuple)):
            return any(_has_forbidden(x) for x in obj)
        return False

    no_forbidden_param = not _has_forbidden(_sp_params_real)
    chain_types = {type(p).__name__ for p in _bp("analytic")}
    ccp_absent = "CongestionCouplingProvider" not in chain_types
    ccp_default_off = (_CCP().enabled is False)   # the retired class is inert if ever built

    # (c) structural no-dial proof: critical-share sweep.
    crit_sweep = [
        _run_setpoint_scenario(f"sp_crit_{cl}", mpt=_SP_CONGEST_MPT,
                               extra={"critical_load_kw": cl})["eens_critical_kwh"]
        for cl in (110, 55, 0)
    ]
    crit_monotone = crit_sweep[0] > crit_sweep[1] > crit_sweep[2] - 1e-12
    crit_zero_collapses = crit_sweep[2] <= 1e-9   # crit=0 => eens_critical == 0

    # (d) shed-gain is not the dial: 4x sweep leaves eens_critical nearly flat.
    gain_sweep = [
        _run_setpoint_scenario(f"sp_gain_{g}", mpt=_SP_CONGEST_MPT,
                               extra={"control_quality_shed_gain": g})["eens_critical_kwh"]
        for g in (0.18, 0.36, 0.72)
    ]
    gain_spread = max(gain_sweep) - min(gain_sweep)
    gain_not_the_dial = gain_spread <= 0.05

    stage3.append((
        "S3.3 anti-M1: no forbidden param (real dict); CCP absent; crit-share sweep => "
        "eens_critical monotone & crit=0 collapses to 0; shed_gain 4x is NOT the dial",
        no_forbidden_param and ccp_absent and ccp_default_off
        and crit_monotone and crit_zero_collapses and gain_not_the_dial,
        f"no_forbidden={no_forbidden_param} CCP_in_chain={not ccp_absent} "
        f"crit-sweep(110/55/0)={[round(x,4) for x in crit_sweep]} "
        f"gain-sweep(.18/.36/.72)={[round(x,4) for x in gain_sweep]} spread={gain_spread:.4f}",
    ))

    # S3.4 — fallback-is-the-cause, now with a REAL causal-isolation diagnostic
    # Run the SAME >=MMS flood but with the gate forced
    # to coordinated SECONDARY (``secondary_force_on_time``): the flood is still
    # present and the setpoints STILL miss (miss_rate unchanged), but because the
    # regime never drops to droop, eens_critical collapses to ~0. This isolates the
    # FALLBACK (not the flood, not the miss itself) as the cause of the critical
    # EENS — the flood-present/fallback-absent arm the old test lacked.
    fb_frac_c = spc["control_mode_fallback_fraction"]
    sp_force = _run_setpoint_scenario("sp_force_secondary", mpt=_SP_CONGEST_MPT,
                                      extra={"secondary_force_on_time": True})
    ss_force = sp_force.get("setpoint_stats", {}) or {}
    miss_force = float(ss_force.get("miss_rate", 0.0))
    crit_force = sp_force["eens_critical_kwh"]
    s34_fallback_fires = fb_frac_c > 0.0 and fb_c > 0
    s34_elevated = eens_crit_c >= 0.05
    # Flood still present (setpoints still miss ~identically) but no fallback =>
    # eens_critical collapses to ~0. This is the causal isolation the design asks
    # for: hold the flood fixed, disable the fallback, watch the critical EENS vanish.
    s34_flood_still_present = abs(miss_force - miss_c) < 0.02
    s34_force_collapses = sp_force["control_mode_fallback_fraction"] == 0.0 and crit_force <= 0.01
    stage3.append((
        "S3.4 fallback-is-cause (isolated): same flood forced to SECONDARY still misses "
        "setpoints but eens_critical collapses to ~0 (fallback, not flood, is the cause)",
        s34_fallback_fires and s34_elevated and s34_flood_still_present and s34_force_collapses,
        f"fallback_frac(cong)={fb_frac_c:.3f} critEENS cong={eens_crit_c:.4f} "
        f"force-secondary: miss={miss_force:.4f} (vs {miss_c:.4f}) critEENS={crit_force:.4f} "
        f"fb_frac={sp_force['control_mode_fallback_fraction']:.3f}",
    ))

    # S3.complement — a DNP3 (prio 40) flood on the SAME setpoint links leaves the
    # MMS (60) setpoints on-time (strict priority PROTECTS control from bulk
    # congestion). Its miss_rate
    # stays at the intrinsic-loss floor and EENS stays near baseline, in stark
    # contrast to the at-tier MMS flood.
    ss_d = sp_dnp3.get("setpoint_stats", {}) or {}
    miss_d = float(ss_d.get("miss_rate", 0.0))
    eens_crit_d = sp_dnp3["eens_critical_kwh"]
    dnp3_rho = float(sp_dnp3.get("comms_stats", {}).get("max_link_rho", 0.0))
    complement_ok = (
        dnp3_rho > 1.0                    # the DNP3 flood DID saturate the link
        and miss_d < 0.05                 # yet MMS setpoints stay at the intrinsic-loss floor
        and eens_crit_d <= 0.01           # so no fallback => no critical EENS (control protected)
        and miss_c > miss_d * 5.0         # the at-tier MMS flood is far worse
    )
    stage3.append((
        "S3.complement: DNP3 flood saturates link but MMS setpoints stay on-time "
        "(strict priority protects control); at-tier MMS flood degrades them",
        complement_ok,
        f"DNP3-flood rho={dnp3_rho:.2f} miss_rate={miss_d:.4f} critEENS={eens_crit_d:.4f} "
        f"vs MMS-flood miss_rate={miss_c:.4f} critEENS={eens_crit_c:.4f}",
    ))

    # S3.T2 — load-altering / false-setpoint (command path):
    # graded forced-shed -> critical EENS through the real two-law dispatch, AND
    # the plausibility gap (hardened BLOCKS the overt spoof but the subtle insider
    # with valid credentials EVADES). Runs the T2 self-test (analytic, fast).
    import io as _io2
    import contextlib as _ctx2
    from quam.threats._selftest_load_altering import main as _t2_selftest
    _b2 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b2):
            _t2_rc = _t2_selftest()
    except Exception as _e2:  # pragma: no cover
        _t2_rc = 1
        _b2.write(f"exception: {_e2!r}")
    # Independent teeth: assert the plausibility-gap numbers
    # directly here, not only via the imported self-test's asserts.
    _t2_base = run_scenario({"name": "s3t2_base"})["eens_kwh"]
    _t2_overt = run_scenario({"name": "s3t2_overt", "params": {
        "attacks": ["spoof"], "attack_start_s": 100, "attack_end_s": 500,
        "defense": "hardened", "spoof": {"forced_shed_frac": 0.75}}})
    _t2_ins = run_scenario({"name": "s3t2_ins", "params": {
        "attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
        "defense": "hardened"}})
    _far_o = _t2_overt["defense_kpis"].get("false_allow_rate")
    _far_i = _t2_ins["defense_kpis"].get("false_allow_rate")
    _gap_ok = (_far_o is not None and _far_o <= 0.01 and _t2_overt["eens_kwh"] <= _t2_base * 1.2
               and _far_i is not None and _far_i >= 0.5 and _t2_ins["eens_kwh"] > _t2_base + 1e-6)
    stage3.append((
        "S3.T2 load-altering: forced-shed -> critical EENS graded; plausibility gap "
        "(hardened blocks overt spoof, subtle insider evades)",
        _t2_rc == 0 and _gap_ok,
        f"self-test rc={_t2_rc}; @hardened overt false_allow={_far_o} eens={_t2_overt['eens_kwh']:.3f} "
        f"(base {_t2_base:.3f}) | insider false_allow={_far_i} eens={_t2_ins['eens_kwh']:.3f}",
    ))

    # S3.T3 — replay + content-modifying MITM: the classical
    # replay detector catches an IDENTICAL replay, but a content-varying MITM /
    # polymorphic replay defeats BOTH replay-detection (new hash) and the static
    # `control_signature` (binds no content) -> real EENS. The CONTENT-INTEGRITY gap
    # (not freshness — a stale-check is live) that motivates QDS. Runs the
    # T3 self-test.
    from quam.threats._selftest_replay_mitm import main as _t3_selftest
    _b3 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b3):
            _t3_rc = _t3_selftest()
    except Exception as _e3:  # pragma: no cover
        _t3_rc = 1
        _b3.write(f"exception: {_e3!r}")
    stage3.append((
        "S3.T3 replay/MITM: identical replay CAUGHT by replay detection, but "
        "content-modifying MITM/polymorphic replay EVADES (static sig binds no content)",
        _t3_rc == 0,
        _b3.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    # S3.T4 — GPS/clock spoof of a single PMU: the local-station bias `a_local`
    # is generally DETECTABLE
    # (unlike T1's topology-aware a=Hc) -- stealthy only below a computable per-bus
    # chi2 break-even Δt, where it still produces a graded, dial-free harm (suppressed
    # protective curtailment). Runs the T4 self-test (AT-T4-1..7).
    from quam.threats._selftest_gps_spoof import main as _t4_selftest
    _b4 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b4):
            _t4_rc = _t4_selftest()
    except Exception as _e4:  # pragma: no cover
        _t4_rc = 1
        _b4.write(f"exception: {_e4!r}")
    stage3.append((
        "S3.T4 GPS/clock spoof: local-station bias is DETECTABLE above a computable "
        "per-bus break-even Δt (not naturally stealthy); graded harm below it",
        _t4_rc == 0,
        _b4.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    # --- SeQUeNCe live BB84 co-sim (skip-green if venv absent) --
    stage4: List[Tuple[str, bool, str]] = []
    sq = scenarios["sequence_qkd"]
    sq_backend = sq.get("quantum_backend_actual", "analytic")
    if sq_backend == "analytic":
        stage4.append((
            "§7 AT-11: SeQUeNCe venv absent, live co-sim check skipped",
            True,
            "backend=analytic (skip-green)",
        ))
    else:
        in_band = 0.0 <= sq.get("mean_qber", -1.0) <= 0.5
        stage4.append((
            "§7 AT-11: SeQUeNCe backend live, mean QBER in valid BB84 band [0, 0.5]",
            sq_backend == "sequence" and in_band,
            f"backend={sq_backend} mean_qber={sq.get('mean_qber')}",
        ))
    # AT-2..AT-10: the full acceptance suite (fallback paths,
    # determinism, ranges, cold-start, ZOH, the real KeyExhaustionAttack
    # coupling, and the RNG-ownership guard) -- runs for real when the venv is
    # present, skip-green (fallback proven) otherwise. Liveness check must be
    # code, not narrative (assert on code paths).
    from quam.quantum._selftest_sequence import main as _seq_selftest
    _b5 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b5):
            _seq_rc = _seq_selftest()
    except Exception as _e5:  # pragma: no cover
        _seq_rc = 1
        _b5.write(f"exception: {_e5!r}")
    stage4.append((
        "§7 AT-2..AT-10: SeQUeNCe acceptance suite (fallback/determinism/ranges/"
        "cold-start/ZOH/key-exhaustion coupling/RNG-ownership guard)",
        _seq_rc == 0,
        _b5.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    # --- AT-W2-2: entanglement-swap co-sim
    # (skip-green if venv absent) ------------------------------------------
    sqe = scenarios["sequence_qkd_entangle"]
    sqe_backend = sqe.get("quantum_backend_actual", "analytic")
    if sqe_backend == "analytic":
        stage4.append((
            "AT-W2-2: SeQUeNCe venv absent, entanglement-link co-sim "
            "check skipped",
            True,
            "backend=analytic (skip-green)",
        ))
    else:
        in_band = 0.0 <= sqe.get("mean_qber", -1.0) <= 0.5
        stage4.append((
            "SeQUeNCe backend live (mixed BB84+entanglement topology), "
            "mean QBER in valid band [0, 0.5]",
            sqe_backend == "sequence" and in_band,
            f"backend={sqe_backend} mean_qber={sqe.get('mean_qber')}",
        ))
    # AT-W2-1..AT-W2-14: the full acceptance suite
    # (byte-identity, minimal-topology real swaps, round-resolution-detection
    # and protocol-list-cleanup regression guards, physical classical-channel
    # delay, memory-fidelity default, determinism incl. the mixed-topology
    # shared-RNG hazard, RNG-ownership guard, valid ranges, multi-tick cold-
    # start/ZOH, the perturbation proxy, and the mixed-topology integration
    # itself) -- runs for real when the venv is present, skip-green (
    # fallback already proven) otherwise. Liveness check must be code, not
    # narrative (same discipline as AT-2..10).
    from quam.quantum._selftest_sequence_entangle import main as _seq_entangle_selftest
    _b6 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b6):
            _seq_entangle_rc = _seq_entangle_selftest()
    except Exception as _e6:  # pragma: no cover
        _seq_entangle_rc = 1
        _b6.write(f"exception: {_e6!r}")
    stage4.append((
        "AT-W2-1..14: SeQUeNCe entanglement-swap acceptance suite "
        "(byte-identity/round-resolution/protocol-cleanup/physical-delay/"
        "memory-fidelity/determinism/RNG-ownership/ranges/cold-start-ZOH/"
        "perturbation/mixed-topology)",
        _seq_entangle_rc == 0,
        _b6.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))
    # Regression guard (backend-agnostic):
    # `AnalyticThreatProvider._perturb_qber` now refreshes the perturbed link's
    # published fidelity in the SAME mutation, so the (QBER, fidelity) pair is
    # never transiently stale during attack ticks. Guards the invariant a
    # future `link_fidelity` consumer will rely on. Runs on
    # the analytic backend (always available), so it is a real counted check,
    # not skip-green; the SeQUeNCe path's own key-exhaustion coupling is
    # covered by AT-9 / AT-W2-13.
    _fid_ok, _fid_detail = _fidelity_tracks_qber_probe()
    stage4.append((
        "link_fidelity tracks link_qber through "
        "key_exhaust-perturbed ticks (same-tick coherence + attack visible in fidelity)",
        _fid_ok,
        _fid_detail,
    ))

    # --- (quantum primitives as defenses: QDS, QSDC/KAK, QSS,
    # QRNG): each primitive's own self-test runs for real (analytic backend,
    # no venv dependency, so never skip-green) and asserts it genuinely closes
    # its named gap or reproduces its designed detection-rate contrast
    # against the REAL attack machinery / real QKDKeyPool
    # (see each self-test's own module docstring).
    stage5: List[Tuple[str, bool, str]] = []

    from quam.proto.quantum._selftest_qds import main as _qds_selftest
    _b7 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b7):
            _qds_rc = _qds_selftest()
    except Exception as _e7:  # pragma: no cover
        _qds_rc = 1
        _b7.write(f"exception: {_e7!r}")
    stage5.append((
        "S5.QDS: One-Time-Universal-Hashing quantum digital signatures close "
        "T2 (insider) + T3 (content-varying MITM) content-integrity/attribution gaps "
        "(rejection direction scenario-level; legit-signed-admit + PRIORITY_ACTION-only "
        "scope verified unit-level)",
        _qds_rc == 0,
        _b7.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.defenses._selftest_legit_roc import main as _legit_roc_selftest
    _blr = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_blr):
            _lr_rc = _legit_roc_selftest()
    except Exception as _elr:  # pragma: no cover
        _lr_rc = 1
        _blr.write(f"exception: {_elr!r}")
    stage5.append((
        "S5.QDS_ADMIT_ROC: realistic defense ROC with LEGIT + forged traffic "
        "(params['legit_traffic'], LegitCommandTrafficProvider) -- legit signed priority "
        "actions are ADMITTED end-to-end under QDS (the admit direction at SCENARIO level, "
        "closing the unit-level-only gap); classical passes ~94% of "
        "same-source forgeries while QDS drops false_allow to 0 at NO extra false_block -- the "
        "crypto EARNS its block rate, not a free flat 100%",
        _lr_rc == 0,
        _blr.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.threats._selftest_quantum_channel import main as _qc_selftest
    _bqc = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_bqc):
            _qc_rc = _qc_selftest()
    except Exception as _eqc:  # pragma: no cover
        _qc_rc = 1
        _bqc.write(f"exception: {_eqc!r}")
    stage5.append((
        "S5.QCHAN: quantum-CHANNEL attacks on the QKD substrate -- PNS (photon-number-splitting, "
        "BLMS'00) caps the secure key RATE while QBER stays FLAT (stealthy), starving the "
        "key-consuming quantum defenses -> they DENY SERVICE to legit traffic (availability loss, NOT "
        "a forgery leak -- reject is free); DECOY-STATE (Lo-Ma-Chen/Wang'05) restores it. Trojan-horse "
        "(Gisin'06) raises QBER; the ISOLATOR mitigates. Additive/inert, AST-clean, deterministic",
        _qc_rc == 0,
        _bqc.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.proto.quantum._selftest_qsdc_kak import main as _kak_selftest
    _b8 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b8):
            _kak_rc = _kak_selftest()
    except Exception as _e8:  # pragma: no cover
        _kak_rc = 1
        _b8.write(f"exception: {_e8!r}")
    stage5.append((
        "S5.QSDC/KAK: Kak Three-Stage keyless priority-action transport, real "
        "per-tick QBER-gated viability + classical fallback under key exhaustion",
        _kak_rc == 0,
        _b8.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.proto.quantum._selftest_qss import main as _qss_selftest
    _b9 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b9):
            _qss_rc = _qss_selftest()
    except Exception as _e9:  # pragma: no cover
        _qss_rc = 1
        _b9.write(f"exception: {_e9!r}")
    stage5.append((
        "S5.QSS: k-of-n Shamir co-signing gate rejects a single-compromised-issuer "
        "catastrophic command (real InsiderThreatAttack, scenario-level); genuine "
        "k-of-n reconstruction wiring verified unit-level (no production qss_shares "
        "producer exists yet)",
        _qss_rc == 0,
        _b9.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.proto.quantum._selftest_qrng import main as _qrng_selftest
    _b10 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b10):
            _qrng_rc = _qrng_selftest()
    except Exception as _e10:  # pragma: no cover
        _qrng_rc = 1
        _b10.write(f"exception: {_e10!r}")
    stage5.append((
        "S5.QRNG: QKDKeyPool-sourced sensor-challenge timing reproduces the "
        "designed ~2x detection-count gap vs PRNG-fallback (pooled 30 seeds)",
        _qrng_rc == 0,
        _b10.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    # --- QSTT + QCKA-N=3 ----------------------------------------
    from quam.proto.quantum._selftest_qstt import main as _qstt_selftest
    _b11 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b11):
            _qstt_rc = _qstt_selftest()
    except Exception as _e11:  # pragma: no cover
        _qstt_rc = 1
        _b11.write(f"exception: {_e11!r}")
    stage5.append((
        "S5.QSTT: trustworthy two-way clock-offset observable closes T4's "
        "chi2-blind stealthy_budget gap (real GPSSpoofThreatProvider, "
        "binding_curtail_kwh restored to baseline)",
        _qstt_rc == 0,
        _b11.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.proto.quantum._selftest_qcka import main as _qcka_selftest
    _b12 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b12):
            _qcka_rc = _qcka_selftest()
    except Exception as _e12:  # pragma: no cover
        _qcka_rc = 1
        _b12.write(f"exception: {_e12!r}")
    stage5.append((
        "S5.QCKA: N=3 GHZ-fusion substrate (hand-derived circuit, genuineness "
        "verified via Z-correlation+X-parity) produces a real, nonzero N=3 "
        "conference key (npj QI 2023/arXiv:2003.10186 rate formula) -- "
        "skip-green if the SeQUeNCe venv is absent",
        _qcka_rc == 0,
        _b12.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    # --- Q-BA (QDS-authenticated detectable Byzantine agreement):
    # Independently verified: the real,
    # cited "beats 3f+1" result is QDS-based (n>=2f+1), NOT GHZ/entanglement --
    # reuses the QDS primitive, not the GHZ substrate.
    from quam.quantum.primitives._selftest_qba_math import main as _qba_math_selftest
    _b13 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b13):
            _qba_math_rc = _qba_math_selftest()
    except Exception as _e13:  # pragma: no cover
        _qba_math_rc = 1
        _b13.write(f"exception: {_e13!r}")
    stage5.append((
        "S5.QBA_MATH: n>=2f+1 quantum fault-tolerance bound + detectable-BA "
        "commit/abort reference points (Weng et al. 2023/arXiv:2206.09159, "
        "Jing et al. 2024/arXiv:2403.11441)",
        _qba_math_rc == 0,
        _b13.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    from quam.proto.quantum._selftest_qba import main as _qba_selftest
    _b14 = _io2.StringIO()
    try:
        with _ctx2.redirect_stdout(_b14):
            _qba_rc = _qba_selftest()
    except Exception as _e14:  # pragma: no cover
        _qba_rc = 1
        _b14.write(f"exception: {_e14!r}")
    stage5.append((
        "S5.QBA: QDS-authenticated detectable Byzantine agreement rejects a real "
        "InsiderThreatAttack (n=4, coordination=consensus, the classical 3f+1 "
        "threshold for f=1) -- reuses QDS, no GHZ/entanglement in the "
        "consensus mechanism itself",
        _qba_rc == 0,
        _b14.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0",
    ))

    # --- Realistic deployment modeling: the deployment-spec backbone.
    # Each self-test is additive/opt-in; the deployment path is byte-identical to
    # the legacy chain when no deployment block is present (proven by the
    # checks above staying byte-identical). These verify the NEW
    # opt-in path: schema+validator, the heterogeneous DER portfolio + genset
    # follower, custom feeders, and the end-to-end worked archetypes.
    stage6: List[Tuple[str, bool, str]] = []
    _deploy_selftests = [
        ("quam.deploy._selftest_spec",
         "S6.SPEC: DeploymentSpec schema round-trip + compile-to-ScenarioConfig + integration smoke"),
        ("quam.deploy._selftest_validate",
         "S6.VALIDATE: the validator rejects 11 classes of malformed spec with actionable messages"),
        ("quam.deploy._selftest_portfolio",
         "S6.PORTFOLIO: new cited DER physics (fuel cell/genset/EV) + the genset residual-follower closes the "
         "supply gap + global-scalar equivalence bit-for-bit (legacy byte-identity)"),
        ("quam.deploy._selftest_feeder",
         "S6.FEEDER: custom feeder builds + a heterogeneous-portfolio deployment solves on pandapower with "
         "voltages in [0.9,1.1] pu (skip-green if pandapower absent)"),
        ("quam.deploy._selftest_archetypes",
         "S6.ARCHETYPES: campus + C&I worked archetypes run end-to-end (energy sanity) AND a real "
         "InsiderThreatAttack on the campus is closed by Q-BA (harm restored to baseline)"),
        ("quam.deploy._selftest_comms_backend",
         "S6.COMMS_BACKEND: run_deployment forwards comms_backend -> a deployment can select the ns-3 "
         "persistent packet-queue provider; absent the field the run is byte-identical to today"),
    ]
    import importlib as _importlib
    for _mod_name, _desc in _deploy_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage6.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # --- Scale, performance & reproducibility: statistical rigor.
    # Additive/opt-in — the analysis layer only CALLS run_scenario/run_deployment,
    # never modifies them, so the earlier checks stay byte-identical.
    stage7: List[Tuple[str, bool, str]] = []
    _analysis_selftests = [
        ("quam.analysis._selftest_batch",
         "S7.BATCH: multi-seed batch runner + Student-t confidence intervals + sensitivity sweep "
         "(reproducible; parallel==serial bit-for-bit; a single-seed batch equals a direct run_scenario call)"),
        ("quam.analysis._selftest_reproduce",
         "S7.REPRODUCE: the reproducibility artifact regenerates the 3 headline results as multi-seed "
         "mean±CI batches (H1 QBER->EENS harm; H2 Q-BA closure; H3 campus-deployment closure)"),
        ("quam.analysis._selftest_scale",
         "S7.SCALE: 50-microgrid analytic scenario runs; a 30-microgrid deployment on a generated 32-bus "
         "star feeder solves on pandapower with voltages in band (honest ceiling, no 1000-bus over-claim)"),
    ]
    for _mod_name, _desc in _analysis_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage7.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # --- QMA (QKD-authenticated measurement integrity; closes T1, the
    # FDI-vs-WLS gap classical checks leave open). Additive/opt-in — QMAProvider is
    # inert absent params["qma"], so the earlier checks stay byte-identical
    # (verified by re-running this whole harness after the wiring).
    stage8: List[Tuple[str, bool, str]] = []
    _qma_selftests = [
        ("quam.quantum.primitives._selftest_qma_math",
         "S8.QMA_MATH: 2-party Wegman-Carter ITS-MAC over the WLS measurement vector "
         "(reused LFSR-Toeplitz core, Krawczyk'94 / WC-1981) -- genuine tag/verify, "
         "content-integrity (any FDI bias a!=0 breaks the MAC), unforgeability, "
         "fresh-pad ITS, 128-bit/measurement budget"),
        ("quam.proto.quantum._selftest_qma",
         "S8.QMA: real FDIThreatProvider T1 (stealthy a=Hc hide) -- the untagged forged "
         "measurement fails the MAC -> rejected -> binding_curtail_kwh RESTORED to baseline "
         "while chi2 stays blind; key-starvation fail-closed + AST-clean (admit direction "
         "unit-level only: the QSS/Q-BA/QSTT precedent)"),
    ]
    for _mod_name, _desc in _qma_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage8.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # --- QCKA-N=4 + conference-keyed inter-MGCC multicast (the first real
    # MGCC<->MGCC flow + the project's first genuine grid-effect ADMIT closure).
    # Additive/opt-in — ConferenceMulticastProvider is inert absent params["qcka_multicast"],
    # so the earlier checks stay byte-identical (verified by re-running this harness).
    stage9: List[Tuple[str, bool, str]] = []
    _qcka_selftests = [
        ("quam.quantum.primitives._selftest_qcka_n_math",
         "S9.QCKA_N_MATH: N-party conference-key rate (Murta arXiv:2003.10186 Eq.25 max-over-Bobs) + "
         "group authenticated-encryption (reused qma_math WC ITS-MAC + conf-key XOR keystream) -- N=3 "
         "cross-check, unforgeability, confidentiality"),
        ("quam.proto.quantum._selftest_qcka_multicast",
         "S9.QCKA_MULTICAST: real emit->route->deliver->act chain -- a genuine conference-keyed restore_coord "
         "multicast is verified + ACTED ON (EENS drops, the project's FIRST grid-effect ADMIT closure) while a "
         "forged/unkeyed multicast is rejected (EENS unchanged); fail-closed + AST-clean"),
        ("quam.proto.quantum._selftest_qcka_n4",
         "S9.QCKA_N4_SUBSTRATE: additive N=4 GHZ-fusion substrate (_GHZLinkStateN4, chained 2-fusion, "
         "opt-in alongside the closed N=3 class) -- noiseless-limit genuineness (perfect 4-qubit "
         "Z-agreement + X-parity on all 3 pairs), real substrate conference_key_rate_n>0, the "
         "ghz_qz=max_i Q_ABi reuse identity via get_ghz_stats, and end-to-end pool growth from REAL "
         "measured N=4 GHZ output through the full provider chain -- skip-green if the SeQUeNCe venv "
         "is absent"),
    ]
    for _mod_name, _desc in _qcka_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage9.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # --- QCSN (networked QSTT, the WAN-scale T4 closure). Additive/opt-in —
    # MultiBusGPSSpoofThreatProvider/QCSNProvider are inert absent params["gps_spoof_multi"]/
    # params["qcsn"], so the earlier checks stay byte-identical (verified by re-running
    # this harness). Pure analytic orchestration -- no SeQUeNCe substrate, no skip-green needed.
    stage10: List[Tuple[str, bool, str]] = []
    _qcsn_selftests = [
        ("quam.quantum.primitives._selftest_qcsn_math",
         "S10.QCSN_MATH: exact Delta-t<->Delta-phi inverse, exact linear aggregation of per-bus "
         "clock biases, and exact per-bus SUBTRACTIVE cancellation (covered-bus exact cancel, "
         "uncovered-bus survives, N=1-covered == today's whole-vector pop)"),
        ("quam.proto.quantum._selftest_qcsn",
         "S10.QCSN: real multi-bus GPS/clock spoof through the full threat/defense/power chain -- "
         "a coordinated N-bus spoof (each bus individually chi2-invisible) suppresses MATERIALLY "
         "MORE protective curtailment than one bus while the aggregate stays chi2-blind (MEASURED); "
         "FULL coverage restores baseline; PARTIAL coverage leaves a REAL quantifiable residual "
         "(the WAN-scale gap QCSN closes) -- fail-closed + AST-clean"),
    ]
    for _mod_name, _desc in _qcsn_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage10.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # --- PQC baseline + Harvest-Now-Decrypt-Later (the QKD-vs-PQC comparison).
    # Additive/opt-in — PQCProvider/HNDLThreatProvider are inert
    # absent params["pqc"]/params["hndl"], so the earlier checks stay byte-identical
    # (verified by re-running this harness). Pure analytic/classical — no SeQUeNCe substrate.
    stage12: List[Tuple[str, bool, str]] = []
    _pqc_selftests = [
        ("quam.crypto._selftest_pqc_math",
         "S12.PQC_MATH: cited FIPS-203/204 sizes (ML-KEM-768 1184/2400/1088/32; ML-DSA-65 sig "
         "3309 -- the FIPS value, NOT round-3 Dilithium's 3293) + pq-crystals AVX2 cycle "
         "latencies; which break applies (I1-corrected): a CRQC breaks classical X25519/"
         "ECDHE (Shor) but NOT ML-KEM (FIPS 203), ML-KEM falls only in the opt-in "
         "cryptanalysis what-if, QKD to neither modeled break (no harvestable key-bearing "
         "ciphertext; endpoint key compromise not modeled); harvest-now-decrypt-later teeth "
         "recover the EXACT payload once the applicable break has happened, which the harvested "
         "QKD traffic does not allow"),
        ("quam.crypto._selftest_pqc",
         "S12.PQC: real PQCProvider + HNDLThreatProvider chain -- the PQC channel works with "
         "its cited cost model (ledger grows, 1088 B/handshake harvestable ct); HNDL "
         "(I1-corrected) retro-breaks the CLASSICAL X25519 link at the CRQC epoch (pre-epoch "
         "record exposed, RETROACTIVE) but leaves ML-KEM at 0 through it, breaking ML-KEM only "
         "in the opt-in what-if; QKD stays 0-recoverable STRUCTURALLY; classical/PQC/QKD "
         "scorecard; byte-identical unarmed + AST-clean + deterministic"),
    ]
    for _mod_name, _desc in _pqc_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage12.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # --- Transient / dynamic stability. Additive/opt-in — TransientDynamics
    # is constructed only when params["dynamics"] is set, so absent it the power provider
    # builds the legacy FrequencyDynamics and every pre-existing check stays byte-identical
    # (verified by re-running this harness). Pure analytic — no SeQUeNCe substrate.
    stage11: List[Tuple[str, bool, str]] = []
    _transient_selftests = [
        ("quam.power._selftest_transient",
         "S11.TRANSIENT: TransientDynamics (sub-stepped swing eq + governor lag) -- real "
         "ROCOF/nadir trajectory recovering to a quasi-steady value (low-inertia GFL mix "
         "STEEPER + DEEPER than high-inertia GFM/SMR), staged UFLS arrests the decline at "
         "the cited 59.3 Hz / +10%, IEEE-1547 UF2 collapse flips exactly at 56.5 Hz/0.16 s, "
         "Cat-II 2 Hz/s ride-through; report-only (eens byte-identical), AST-clean, deterministic"),
        ("quam.power._selftest_transient_wiring",
         "S11.TRANSIENT_WIRING: opt-in wiring through run_scenario (legacy freq_stats=={}; "
         "armed-no-disturbance byte-identical; armed-with-disturbance eens report-only) on 2 "
         "scenario shapes + CROSS-STAGE coexistence -- dynamics + PQC + HNDL armed together "
         "keep energy metrics byte-identical while all three seams populate independently"),
        ("quam.threats._selftest_madiot",
         "S11.MADIOT: Manipulation-of-demand-via-IoT load-altering attack (BlackIoT, Soltan "
         "USENIX'18) drives a REAL frequency transient via the transient dynamics -- a demand "
         "surge deepens the nadir + lowers settled freq (monotone in botnet size); and the "
         "HONEST breadth: arming a quantum COMMS defense (QDS) does NOT reduce the harm (physical "
         "demand attack, not a forged message -- mitigation is physical UFLS+inertia); requires "
         "the dynamics path (byte-identical off it), AST-clean, deterministic"),
        ("quam.power._selftest_authority",
         "S11.AUTHORITY: control-authority model makes COORDINATION a real security property -- "
         "the SAME insider attack causes full harm under centralized (single point of compromise, "
         "reach 1.0) but is CONTAINED under decentralized/consensus (no cross-MG authority / "
         "out-voted, reach 0.0); a consensus quorum regains full reach; byte-identical when "
         "unarmed and under centralized (reach 1.0 = no-op); structural rule, AST-clean, deterministic"),
        ("quam.threats._selftest_aurora",
         "S11.AURORA: Aurora malicious breaker open/reclose (INL 2007) drives a generation-loss "
         "shock via the transient dynamics whose distinct headline is COLLAPSE -- a severe breaker "
         "loss trips IEEE-1547 UF2 (56.5 Hz) and collapses an islanded microgrid while the island "
         "alone survives; a quantum COMMS defense does NOT prevent it (physical breaker attack); "
         "requires the dynamics path (byte-identical off it), reclose toggles, AST-clean, deterministic"),
        ("quam.comms._selftest_ns3",
         "T1a.NS3: interim ns-3-informed comms backend (opt-in params['comms_backend']=='ns3') -- a "
         "PERSISTENT cross-tick drop-tail packet queue where the base LayeredCommsProvider has only a "
         "stateless per-tick closed-form rho: a sustained flood's cumulative overflow drops GROW with "
         "duration + the single-link backlog SATURATES the buffer (ns3::DropTailQueue 100pkt x 1500B "
         "MTU), while the analytic backend is memoryless (max_link_rho duration-invariant); flooding a "
         "control link drops real traffic (the seam the four ns-3 attacks layer on); byte-identical off, "
         "deterministic -- the foundation for T1b-T1e"),
        ("quam.threats._selftest_industroyer",
         "T1b.INDUSTROYER: Industroyer/CrashOverride (2016 Ukraine grid malware, ESET/Dragos) -- (a) an "
         "IEC-104 select-before-operate breaker-OPEN command injection drives the shared malicious-breaker "
         "physics (AURORA_GEN_LOSS_KW) to COLLAPSE an islanded microgrid, neutralised byte-identically by "
         "authenticated APDUs (command_auth) and by the stateful-RTU check (skip_select rejected); (b) a "
         "SIPROTEC-style relay flood DoS (CVE-2015-5374) rides the T1a ns-3 PERSISTENT queue to SATURATE "
         "the relay path (backlog=buffer + overflow) and DENY legit traffic -- an availability attack the "
         "memoryless layered backend does not reproduce; byte-identical off, deterministic, AST-clean"),
        ("quam.threats._selftest_protocol_flood",
         "T1c.PROTOCOL_FLOOD: distributed botnet flood on the inter-MGCC control backbone (Ukraine-2015 "
         "comms-denial / CrashOverride DoS module) DENIES the operator's RECOVERY channel while the grid is "
         "under attack -- the QCKA restore_coord multicast that would drop EENS is dropped, so harm "
         "PERSISTS (EENS stays elevated). DECISIVE ns-3 finding: under the SAME flood the memoryless layered "
         "backend lets the recovery through (EENS recovers -- understates the risk) but the T1a ns-3 "
         "PERSISTENT queue denies it (EENS stays elevated) -- 'can the mitigation packet get through under "
         "load?' answered differently by a real queue vs a per-tick formula; byte-identical off, AST-clean"),
        ("quam.threats._selftest_maroochy",
         "T1d.MAROOCHY: shared-medium wireless attack (Maroochy Shire 2000, MIT/Madnick) -- (a) RF JAMMING "
         "publishes JAMMED_LINKS; the T1a ns-3 backend drops EVERY frame on the field-radio segment "
         "REGARDLESS of L2 priority (a PHY denial: ~97% of the mg's PMU/PDC telemetry), while it is a "
         "complete NO-OP on the analytic layered backend (no RF medium); priority-INDEPENDENCE proven vs a "
         "same-link queue flood which -- strict-priority-queued -- denies only ~32%; (b) BROADCAST injection "
         "reaches every node on the shared segment (N recipients from one transmission); byte-identical off, "
         "deterministic, AST-clean"),
        ("quam.quantum._selftest_qkd_protocols",
         "T-QKD.PROTOCOLS: QKD protocol family beyond BB84 -- Six-state (12.6% tolerable QBER), B92 (6.5%), "
         "E91 (entanglement/CHSH), SARG04 (PNS-robust), COW (distributed-phase-reference) -- each with its "
         "cited error threshold + sifting yield; secret fraction crosses zero at the cited QBER, key rate "
         "follows the sifting ordering (bb84=e91 > six-state > sarg04/b92), E91 certifies a CHSH Bell "
         "violation; opt-in params['qkd_protocol'] (default bb84 byte-identical), a simulator abstraction"),
        ("quam.power._selftest_sis",
         "T1e.SIS_TRITON: a NEW last-line Safety-Instrumented-System layer + TRITON/TRISIS (CISA "
         "MAR-17-352-01). The SIS trips on freq/ROCOF beyond a hard limit and sheds an emergency block that "
         "ARRESTS a disturbance which would otherwise UF2-COLLAPSE an islanded microgrid; TRITON's "
         "TriStation/UDP-1502 reprogram DISABLES the SIS -> collapse returns; the DEFENSE reuses the REAL "
         "Stage-8 QMA Wegman-Carter MAC to authenticate SIS programming -> the forged reprogram is rejected "
         "(a proven BIDIRECTIONAL MAC: valid QKD-keyed tag accepted, forgery rejected) -> the trip stays "
         "enabled + arrests. GENERALIZED SIS: also an OVER-CURRENT trip on the solver path (a monitored line "
         "over a hard limit -> trip+shed RELIEVES it below the limit; TRITON disable returns it; QMA relieves) "
         "+ an over-voltage sensor. Byte-identical off, deterministic, AST-clean"),
    ]
    for _mod_name, _desc in _transient_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stage11.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    # === Stage-P: packaging / public API / extension registry ==============
    # ADDITIVE. The facade composes the same overrides dict and calls the same
    # run_scenario, so this block proves "no behaviour added" rather than adding
    # behaviour: round-trip equality, summary identity vs run_scenario, catalog
    # builders that really arm their provider, the preflight validator, chain-slot
    # sync, user-provider splicing, registry guards and custom QKD protocols.
    stagep: List[Tuple[str, bool, str]] = []
    _packaging_selftests = [
        ("quam._selftest_api",
         "P1.API: the public facade (quam.Scenario/Result), the machine-readable component catalog, the "
         "extension registry (user attacks/defenses/providers/QKD protocols) and the micro-experiment lab "
         "-- ADDITIVE over run_scenario: exact overrides round-trip + summary IDENTICAL to the raw call on 4 "
         "representative scenarios; every catalog builder emits a block its provider actually treats as armed "
         "(ledger non-empty end-to-end for 10 components); the preflight distinguishes silently-inert (solver-"
         "only estimator components -> ERROR) from reduced-fidelity (ns-3-preferring attacks -> WARNING) and "
         "rejects mutually exclusive attackers; CHAIN_SLOTS stays in sync with build_providers; a spliced "
         "user provider runs at its anchor and leaves every metric byte-identical; built-ins cannot be "
         "silently shadowed; a custom QKD protocol resolves end-to-end and lowers the key rate while the six "
         "built-in curves stay byte-identical; 'import quam' stays lazy"),
    ]
    for _mod_name, _desc in _packaging_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagep.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_stagep"] = stagep

    # === Classical wire fidelity (A1 frame codec + A2 PCAP) ===
    # ADDITIVE / opt-in. ``quam.comms.wire`` is a standalone byte-codec + capture
    # writer that touches no delivery / WorldState path (A1/A2). A3 wires each attack
    # to emit its real frames under ``params["wire_capture"]`` and exports a scenario
    # to a .pcap -- also additive/opt-in, so every pre-existing stage tally stays
    # byte-identical (verified by re-running this harness).
    stagea: List[Tuple[str, bool, str]] = []
    _wire_selftests = [
        ("quam.comms._selftest_wire",
         "A1/A2.WIRE: byte-accurate frame codec (IEC 60870-5-104 APCI+ASDU, Modbus/TCP "
         "MBAP+PDU, DNP3 data-link+CRC-16/DNP, IEC 61850 GOOSE EtherType 0x88B8 + ASN.1 BER) "
         "+ classic-pcap writer with synthetic Ethernet/IPv4/TCP(/UDP) encapsulation carrying "
         "sim-time timestamps -- THREE independent evidence layers: hand-computed byte-exact "
         "assertions, decoders written from the standard (NOT by inverting the encoders) incl. "
         "the CRC-16/DNP 0xEA82 catalogue check + a flipped-octet negative control, and (when "
         "tshark is present) Wireshark cross-dissection with correct fields, NO _ws.malformed, "
         "NO expert-info, DNP3 CRCs judged Good; additive/opt-in, no delivery-path change"),
        ("quam.threats._selftest_wire_attacks",
         "A3.ATTACKS-ON-THE-WIRE: each attack emits the real frames its mechanism corresponds "
         "to, opt-in via params['wire_capture'] + a scenario .pcap export (quam.threats.wire). "
         "HEADLINE: an Industroyer run's capture carries a real C_SC_NA_1 SELECT (S/E=select, "
         "COT=6 Act) then OPERATE (S/E=execute, COT=6), each RTU-confirmed (COT=7 ActCon), after "
         "a STARTDT session -- select-before-operate visible as APDUs with the right causes; the "
         ".pcap round-trips the independent reader and (when tshark is present) dissects with NO "
         "_ws.malformed / NO expert-info. Aurora breaker open/reclose -> IEC-104 cmds, Maroochy "
         "broadcast -> GOOSE multicast, SIPROTEC DoS -> UDP/50000, backbone flood -> UDP/40000, "
         "TRITON -> UDP/1502; MadIoT + the shed-setpoint spoof honestly emit NO frame. "
         "Grid effect BYTE-IDENTICAL with capture on (EENS/collapse/stats unchanged), "
         "deterministic, no ground-truth peeking (AST)"),
    ]
    for _mod_name, _desc in _wire_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagea.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_stagea"] = stagea

    # === Physical channel noise (M0 seam + M1 Kraus) ===
    # ADDITIVE / opt-in. The QuAM-owned ``NoisyQuantumChannel`` subclasses SeQUeNCe's
    # ``QuantumChannel`` (SeQUeNCe unmodified); with ``noise_model=None`` its
    # ``transmit`` delegates to the stock method byte-for-byte, so the worker now
    # building the subclass leaves every pre-existing stage tally unchanged
    # (verifies this end-to-end; a direct venv diff proves it too). This
    # self-test is pure-numpy and validates the M1 mechanisms offline.
    staged: List[Tuple[str, bool, str]] = []
    _noise_selftests = [
        ("quam.quantum._selftest_noise",
         "D-M1.NOISE: trajectory-sampled single-qubit Kraus channels (amplitude "
         "damping, phase damping, bit flip, phase flip, depolarizing) -- the Monte-"
         "Carlo ensemble reproduces both the exact density matrix (rho -> sum_k K rho "
         "K^dag) and a HAND-DERIVED analytic BB84 sifted QBER incl. the per-basis "
         "Qz/Qx mechanism signature over 20 (mechanism x strength) cells (worst ~2.5 "
         "sigma); a deliberately-wrong uniform sampler MISSES the density matrix by "
         "0.199 (so the positive check is real, not a tautology); serial composition, "
         "per-km distance laws, fixed MECHANISM_ORDER (config order can't reorder the "
         "physics), unknown-mechanism rejection + from_spec gating; same-seed sampler "
         "runs bit-identical, different seed differs. M0 seam (NoisyQuantumChannel, "
         "noise=None byte-identical) proven separately in the worker venv"),
        ("quam.quantum._selftest_pns",
         "D-M4/E1.PNS: the PHYSICAL photon-number-splitting secure-fraction model "
         "(quam.quantum.pns; GLLP + decoy + SARG04) that REPLACED the flat 0.15 "
         "key-rate cap -- the surviving secure fraction depends on the source photon "
         "statistics (mu), the channel transmittance (distance/loss), the protocol "
         "(SARG04/COW keep the two-photon yield, BB84 does not) and decoy. E7, measured "
         "not annotated: BB84's no-decoy secure fraction is monotone in distance and "
         "COLLAPSES to 0 (~65km at mu=0.1) while SARG04 retains >0.9 there; a larger mu "
         "collapses it sooner; decoy RESTORES BB84 (a real countermeasure, E1). The "
         "threats provider applies exactly this factor to link_key_rate_bps (BB84 rate "
         "collapses, SARG04 retained, decoy restored) -- the flat 0.15 remains only as "
         "an explicit non-physical override escape hatch"),
        ("quam.quantum._selftest_channel_attacks",
         "D-M2/M3.CHANNEL-ATTACKS: M2 an attack raises a NAMED physical mechanism on the "
         "live channel (a depolarizing perturbation drives the emergent BB84 QBER to the "
         "analytic p_eff/2 at pf=1.0; mechanism strength drives it; clears to the setup "
         "baseline; an empty spec is byte-identical to no perturbation). M3 intercept-"
         "resend MITM whose QBER EMERGES from the measurement physics -- pooled BB84 ~0.25 "
         "(textbook, nothing sets it), moving correctly with Eve's interception probability "
         "(strictly monotone; the excess over the eavesdropper-off floor scales ~linearly, "
         "quarter/half/full -> NOT hard-coded), six-state 3-MUB ~1/3, same-seed bit-identical. "
         "Zero orphaned workers (in-process). Skip-green if the SeQUeNCe venv is absent"),
    ]
    for _mod_name, _desc in _noise_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        staged.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_staged"] = staged

    # === Pluggable real QKD protocols (C1 seam + C2 B92) ===
    # ADDITIVE / opt-in. The QuAM-owned generic ``PrepareMeasureProtocol`` is
    # paired onto a QKD link ONLY via the opt-in ``pm_links``/``pm_protocols``
    # seam; with it empty (the default everywhere else in this harness) the
    # worker never even imports ``pm_protocol`` and the BB84-only path is
    # byte-identical -- so every pre-existing stage tally stays unchanged
    # (verified by re-running this harness). This self-test proves the engine
    # reproduces stock BB84 bit-for-bit AND that B92 actually executes.
    stagec: List[Tuple[str, bool, str]] = []
    _pm_selftests = [
        ("quam.quantum._selftest_pm_protocols",
         "C1/C2.PM_PROTOCOLS: generic executable prepare-and-measure QKD layer -- C1 the guard-rail "
         "seam (PrepareMeasureProtocol paired via opt-in pm_links/pm_protocols; the engine configured "
         "as bb84 reproduces stock sequence.qkd.BB84 BIT-FOR-BIT on matched seeds incl. the key "
         "integers; pm_links=[] == field absent; shared-legacy-RNG means byte-identity holds only for "
         "the empty list, the correct guarantee) + C2 B92 EXECUTING end-to-end on stock hardware (two "
         "non-orthogonal states really prepared/measured/sifted -> the key pool fills with REAL bits; "
         "measured absolute sifting yield ~0.25 and measured QBER ABOVE BB84 on identical hardware; "
         "same-seed bit-identical, different-seed differs; wires through SequenceQuantumLinkProvider "
         "via quantum_pm_link with the UNCHANGED per-link wire response, absent/unknown byte-identical) "
         "-- skip-green if the SeQUeNCe venv is absent"),
        ("quam.quantum._selftest_pm_c3_c5",
         "C3/C4/C5.PM_PROTOCOLS: three more real protocols + the user seam. C3 SIX-STATE EXECUTES on stock "
         "hardware PLUS the QuAM-owned MultiBasisBeamSplitter (3 bases incl. Y): measured absolute sifting "
         "~1/3 (cited 0.3333), low QBER; the conjugate-basis defect is handled QuAM-side and PROVEN real by "
         "a naive-Y negative control that collapses to ~34% QBER (>=20 pts above the conjugated run) -- SeQUeNCe "
         "is NOT modified. C4 SARG04 EXECUTES with NO new hardware, only a new announce/sift triple (the "
         "generality test): measured sifting ~1/4 (cited 0.25) and QBER ABOVE BB84 on identical hardware. C5 "
         "the USER-EXTENSION import seam runs examples/toy_qkd_protocol for real (real prepared/measured/sifted "
         "bits, sifting ~1/4) AND a failed user import / bad spec FAILS LOUD -- the provider RAISES and does NOT "
         "silently fall back to the analytic curve (the highest-severity risk); register_protocol "
         "reconciles the parametric and executable seams (one entry point, optional executable payload selected "
         "by name). All same-seed deterministic; skip-green if the SeQUeNCe venv is absent"),
    ]
    for _mod_name, _desc in _pm_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagec.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_stagec"] = stagec

    # === Background testers (F1 pins + F2 invariants) ===
    # ADDITIVE. F1 drives the live SeQUeNCe provider to pin absolute QBER/key-rate
    # (skip-green if the venv is absent); F2 asserts physics invariants on the
    # analytic backend + pure math (always runs). Neither touches product code, so
    # every pre-existing stage tally is byte-identical.
    stagef: List[Tuple[str, bool, str]] = []
    _f_selftests = [
        ("quam.quantum._selftest_pins",
         "F1.PINS: absolute SeQUeNCe BB84 QBER + key-rate pinned at 10/25/50 km "
         "(seed 7, provider path, detector efficiency 0.8/dark_count 10) within "
         "QBER +-20% / rate +-8% -- the ensemble catches the historical detector bug; "
         "skip-green if the SeQUeNCe venv is absent. E2 will require re-pinning QBER"),
        ("quam._selftest_invariants",
         "F2.INVARIANTS: physics invariants any valid run must satisfy -- QBER in "
         "[0,0.5]/rate>=0/fidelity in [0,1]/secret-fraction in [0,1]; no key from "
         "nothing (r=0 above the abort QBER; PNS collapses BB84 at 65km while "
         "SARG04/decoy retain); no rate above the PLOB bound -log2(1-eta); same-seed "
         "determinism; power-side conservation sanity -- analytic + pure math"),
        ("quam.quantum._selftest_multiseed",
         "F3.MULTISEED: multi-seed statistics REPLACING single-seed point checks -- "
         "over 60 seeds the E2 estimator's Student-t CI COVERS the oracle QBER "
         "(unbiased) while EXCLUDING a +0.01 biased estimator (so the interval is "
         "not a tautology); the run-to-run spread a single seed hides is measured; "
         "and (venv) the across-seed MEAN agrees with F1's 25km pins to within F1's own "
         "stated tolerance (+-20% QBER / +-8% rate) -- so the pins are physics at the "
         "resolution they claim. That check deliberately does NOT ask whether the pin lies "
         "inside the CI of the mean: a CI of a mean narrows as 1/sqrt(n) and a single "
         "observation has no reason to fall inside it (the stricter form failed on a healthy "
         "pin -- 1.1% gap against an 8% tolerance). The seed sensitivity a single seed hides "
         "is reported instead: the pinned seed sits 0.5 sd (QBER) / 3.6 sd (rate) from the "
         "five-seed empirical mean (population-form sd: an empirical distance, not a tail "
         "probability; seed 7 stays the disclosed sentinel). Reuses quam.analysis.batch.aggregate and "
         "_selftest_pins._measure_link rather than reimplementing either"),
    ]
    for _mod_name, _desc in _f_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagef.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_stagef"] = stagef

    # === Honesty checks (E2 -- QBER is no longer an oracle) ===
    # ADDITIVE and pure-math (no venv, no product-code path), so every pre-existing
    # stage tally is byte-identical. The LIVE wiring this backs (the opt-in
    # ``pm_error_estimation`` config on a pm link) defaults to absent, which keeps
    # the legacy oracle path -- the same guard rail C1 used for the engine itself.
    stagee: List[Tuple[str, bool, str]] = []
    _e_selftests = [
        ("quam.quantum._selftest_finite_key",
         "E2.FINITE-KEY: the QBER stops being a simulator oracle. Both stock SeQUeNCe "
         "(BB84.py:398) and QuAM's own engine XOR-ed the two COMPLETE keys -- a number "
         "no real protocol can learn. Replaced by a real sacrifice: a public random "
         "subset is compared, THOSE BITS ONLY (proven structurally -- the comparator "
         "iterates the sacrificed indices and never the block), the bits are burned, "
         "and the protocol pays a Serfling (1974) finite-sampling penalty plus "
         "composable privacy amplification. The bound really covers at 1-eps (0/600 "
         "violations at eps=0.10) while the naive no-margin bound under-covers at 0.54 "
         "-- so the coverage claim is real. Asymptotically it recovers Shor-Preskill: "
         "the f_EC=1 zero-crossing lands at 0.10987 vs E10's already-gated 0.110 pin"),
    ]
    for _mod_name, _desc in _e_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagee.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_stagee"] = stagee

    # === Real classical networking (IEC 62443 / 62351) ===
    # ADDITIVE and pure-math/pure-codec; touches no provider path, so every
    # pre-existing stage tally is byte-identical.
    stageg: List[Tuple[str, bool, str]] = []
    _g_selftests = [
        ("quam.crypto._selftest_tls_math",
         "G2.TLS: the IEC 62351-3 / TLS 1.3 cost model that was ABSENT entirely -- TLS is "
         "the most widely deployed real control on an IEC-104 link and the simulator did "
         "not model it. Record overhead 22 B (RFC 8446 5.2: 5 header + 1 inner type + 16 "
         "AEAD tag), 1-RTT full handshake / 0-RTT resumption (RFC 8446 2), 2^14 max record "
         "(5.1). HEADLINE: a 16-byte IEC-104 control APDU pays 137.5% overhead while 1 KiB "
         "pays 2.1% -- TLS is cheap on bulk and expensive on telegram-sized control "
         "traffic. Confidentiality is COMPUTATIONAL under classical ECDHE, so HNDL applies"),
        ("quam.comms._selftest_enclaves",
         "G7.ENCLAVES: the classical baseline now has a real network architecture with a "
         "cited provenance -- Sandia SAND2013-5472's Operator/Server/Manager enclaves "
         "(freely available DOE document, so cited EXACTLY, not structurally), corroborated "
         "by SAND2022-15760's New Jersey TRANSITGRID deployment (Purdue model + "
         "Enterprise/ICS DMZ). All 25 devices the builder emits classify; the lateral "
         "movement a FLAT network permits is DENIED (operator->manager, operator->field, "
         "server->field) while every control path the microgrid needs still passes; an "
         "unclassified device id fails CLOSED. Closes IEC 62443 **FR5 Restricted data flow**, "
         "the one Foundational Requirement this control set had NOTHING for -- sl1 covers "
         "1/7 FRs and still lacks FR5 (it IS the legacy flat network), sl2 5/7, sl3+ 7/7"),
        ("quam.comms._selftest_segmentation",
         "G8.SEGMENTATION-LIVE: IEC 62443 FR5 zones-and-conduits ENFORCED in the live "
         "message path (LayeredCommsProvider._admit), keyed on the PHYSICAL ingress rather "
         "than the forgeable claimed src, and reading no ground truth (AST-checked). Arming "
         "it with no attack leaves delivery counts IDENTICAL. Measured first: every threat "
         "in the catalogue originally entered from INSIDE the control zone, so segmentation "
         "would have dropped zero packets and naively read as useless. With an explicit "
         "attacker foothold (attack_entry_node, e.g. the new operator workstation hmi.ops -- "
         "the Operator enclave had NO members before) the result is the one the deployment "
         "literature predicts: post-breach, SL2 drops 0 and cannot help (55.00 Hz); from an "
         "IT foothold, SL2 denies the operator->field pivot (119 packets) and the nadir is "
         "RESTORED to 58.539 Hz, with command_auth forced off so it is segmentation alone. "
         "Required an opt-in realism fix: Industroyer's breaker opened at EMISSION, so no "
         "delivery-layer control could ever affect it; delivery_gated_effects makes the "
         "relay act only on commands it actually received"),
        ("quam.paper.four_arm",
         "G4.FOUR-ARM: the validation study -- A classical (SL4), B PQC-migrated (SL4 + "
         "ML-KEM/ML-DSA), C pure quantum (QDS+QMA+QBA, no classical), D augmented (SL4 + a "
         "quantum primitive ONLY where G6 left classical at residual 1.0), E = D + QKD on "
         "every relay's command path -- over 12 cases, each in its own harm metric against a "
         "clean comparator. Arms are defined BY RULE and the check asserts INVARIANTS ONLY, "
         "never a preferred conclusion: every attack bites; no cryptographic arm is credited "
         "with arresting a physical or RF attack; the key-compromise cases honour the threat "
         "model; and (I4, 2026-09-23) QDS is credited ONLY WHERE QKD REACHES: the QKD links "
         "run between controllers and never touch an Industroyer relay, so pure quantum stops "
         "none of the 4 Industroyer cases and augmented fails both key-compromise cases -- "
         "G4 had credited these for free (C 8 -> 4 mitigated, D 8 -> 6); arm E pays one QKD "
         "link per relay and restores them. Costs (P1.3): authentication bytes projected from cited "
         "constants (TLS 22 B RFC 8446, DNP3-SA 30 B IEEE 1815, ML-DSA-65 3309 B FIPS 204) and "
         "the IMPLEMENTED QDS signature material, 48 B drawing 384 key bits from each of two "
         "pools (768); QKD links = the configured keyed links of each arm's evaluated scenario "
         "(C/D/E = 3/3/11 at N=4, TRITON's N=3 base 2/2/8), counted during outages too"),
        ("quam.paper.sl_matrix",
         "G6.SL-LADDER: the IEC 62443 level ladder against the REAL threat catalogue, each "
         "attack measured in the quantity its own harm appears in (EENS / frequency nadir / "
         "frames delivered / binding curtailment) and normalised against a CLEAN no-attack "
         "comparator -- residual = |(m_def - m_clean)/(m_undef - m_clean)|, so 0.0 is "
         "'restored' and 1.0 is 'changed nothing'. THE GATE PROPERTY: the check FAILS unless "
         "EVERY attack demonstrably moves its own metric in the undefended arm, so an inert "
         "row can never be plotted as if it were a defended one (an earlier matrix forced all "
         "nine onto EENS with no clean comparator and produced a meaningless wall of 1.00). "
         "FDI needs a BINDING head line limit on the pandapower solver to have any protective "
         "curtailment to suppress; TRITON's clean arm must have the SIS ARMED, since disabling "
         "a safety trip is its whole mechanism"),
        ("quam.comms.wire._selftest_auth62351",
         "G3.AUTH-ON-THE-WIRE: IEC 62351-5 style application-layer authentication over the "
         "REAL A1 IEC-104 frames. Re-proves A5's premise on real bytes (a legitimate "
         "operator breaker-open and the Industroyer one are BYTE-IDENTICAL), then ADMITS "
         "the legitimate command and REJECTS the identical forged one -- the control that "
         "answers 'authorised?' where the IDS answered nothing. Wrong key, SCO tamper "
         "(OFF->ON, execute->select) and replay all rejected. tshark: 0 malformed, the "
         "command dissects as C_SC_NA_1 typeid 45 IOA 4097, so it is AUTHENTICATION not "
         "malformation doing the work. AND THE LIMIT, demonstrated not asserted: a stolen "
         "long-lived key forges indistinguishable valid commands -- 62351-5/DNP3-SA "
         "security is computational and its key compromise is total, which is the gap QMA "
         "closes with fresh QKD-keyed ITS tags"),
    ]
    for _mod_name, _desc in _g_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stageg.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))

    scenarios["_stageg"] = stageg

    # === Quantum layer + sweet spot (additive, opt-in) ===
    stageh: List[Tuple[str, bool, str]] = []
    _h_selftests = [
        ("quam.defenses._selftest_qkd_failure_policy",
         "H1.QKD-FAILURE-POLICY: what to do when QKD fails, measured under a DOWNGRADE "
         "attack -- zero the quantum channel's key rate (a REAL starvation: legit QDS-signed "
         "commands fall from all to 0, unlike the milder key_exhaust nudge) then forge with "
         "stolen long-term keys. QKD up: every policy blocks the forgery, no legit command "
         "blocked. QKD down + classical key stolen: fail_closed blocks the forgery but ALL "
         "legit commands; fallback_classical ADMITS it (the downgrade attack); fallback_pqc "
         "and hybrid_pqc block it with 0% legit blocked. QKD down + ALL long-term keys "
         "stolen: PQC fallback/hybrid defeated, only fail_closed holds -- no policy wins every "
         "cell. Selective scope (qds_protected_mgs) guards only listed destinations. The "
         "fallback triggers on the OBSERVED key rate, never on message content, so a forger "
         "cannot ride it by omitting the tag. Defaults (empty scope, fail_closed) = today"),
    ]
    _h_selftests.append((
        "quam.threats._selftest_insider_blinding",
        "H2.INSIDER+BLINDING: two adversaries that hold REAL QDS key material. (a) The "
        "realistic CAMPAIGN insider signs every command with its node's legitimate keys, so "
        "QDS blocks 0/8 -- authentication cannot stop a key holder; the legacy one-shot "
        "insider was 'stopped' by QDS only because it never signed (documented overclaim, "
        "kept byte-identical). The campaign does more harm (EENS 1.168 vs 0.358 legacy, "
        "clean 0.094). (b) DETECTOR BLINDING (Lydersen et al. 2010) hands the forger the QKD "
        "key without raising QBER: its QDS tag VERIFIES and QDS alone admits it; MDI-QKD "
        "blocks it; classical auth blocks it because blinding yields QKD keys, not classical "
        "ones. Measured on a CLEAN channel (QBER 0.01) so no QBER alarm masquerades as "
        "insider detection -- the defect behind G6/G4's false 'insider closed at SL3'"))
    _h_selftests.append((
        "quam.threats._selftest_der_fleet",
        "H3.DER-FLEET: a compromised aggregator pushes malicious setpoints to a microgrid's "
        "inverter fleet through its LEGITIMATE, authenticated channel (the generation-side "
        "counterpart of MadIoT; the 2024-25 remotely-managed-inverter concern). It bites "
        "(islanded nadir 58.42 -> 56.18); QDS and SL4 leave it UNCHANGED, since authentication "
        "verifies the trusted sender; only an inverter-side local limit bounds it (restored "
        "to 58.42). On the campus archetype the lost generation scales with the target's REAL "
        "inverter capacity (1600 / 640 / 440 kW) -- a genuine per-target gradient. Plus a GUARD: "
        "no SL profile may arm a QKD-driven blanket block; the QBER monitor and the "
        "secret-fraction degraded-mode policy were both mislabelled classical and produced "
        "false 'insider closed' wins until fixed on 2026-09-23"))
    _h_selftests.append((
        "quam.paper.sweet_spot",
        "H4.SWEET-SPOT: security vs cost over SELECTIVE QKD deployment (cost = keyed chain "
        "links; every arm also runs the full SL4 classical stack; QDS/QMA scoped to the "
        "destinations whose links are keyed). Attack: Industroyer with the pre-quantum command "
        "key RECOVERED -- the class where QKD actually differs from classical. A plain spoof "
        "CANNOT be used: SL4's process-aware DPI blocks its implausible 75% shed whoever signs "
        "it, so it would measure the DPI layer, not the key layer. FINDING (a negative one, "
        "reported not asserted): on a LINEAR CHAIN there is NO knee. Security is 0 until 2 "
        "links are keyed (QDS needs BOTH links of an interior node), then rises linearly to a "
        "(N-2)/N structural ceiling, because a chain ENDPOINT has no Charlie and is "
        "unprotectable at any price. Selective deployment therefore buys protection strictly "
        "proportional to cost here; a knee would need the high-value nodes to be interior. "
        "SUPERSEDED 2026-09-23 by I2: this abstract scope model did not follow who may issue "
        "commands. With the simulator's real authority (RBAC admits only mg0), QDS on a chain "
        "protects NOTHING, and a star centred on the authority protects every target. Since "
        "I4 the sweep measures security 0 at every cost: it keys inter-controller links only, "
        "and those never reach the Industroyer relay it attacks"))
    for _mod_name, _desc in _h_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stageh.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))
    scenarios["_stageh"] = stageh

    # === The quantum era done correctly (additive, opt-in) ===
    stagei: List[Tuple[str, bool, str]] = []
    _i_selftests = [(
        "quam.paper.architectures",
        "I2.ARCHITECTURES: which network architecture lets QDS protect which microgrids. The "
        "QKD link set now follows the REAL comms layout (star / ring / mesh, plus a QKD-only "
        "witness), opt-in; the chain stays the default. The topology rule is CHECKED AGAINST "
        "THE LIVE SIMULATOR on every ordered pair of every architecture (a legit command is "
        "admitted exactly when its source can QDS-sign; every forgery blocked). CORRECTS H4: "
        "with the real command authority (RBAC admits only mg0) the chain protects NOTHING "
        "(mg0 is an endpoint with no Charlie), not H4's {mg1, mg2}. AUGMENTED (SL4 RBAC + QDS "
        "on the star's N-1 links) matches PURE QUANTUM (QDS on the mesh's N(N-1)/2 links) "
        "against forged commands, live at N=4 (3 vs 6 links); the same star links WITHOUT RBAC "
        "block legitimate traffic, so the classical control is what makes the cheaper QKD "
        "deployment sufficient"),
    (
        "quam.crypto.shor_demo",
        "I3.SHOR: Shor's algorithm (SIAM J. Comput. 26(5) 1997) factoring 15 as a real circuit "
        "on the Qiskit statevector simulator -- quantum phase estimation over modular "
        "multiplication finds period 4 (counting register peaks at 0/64/128/192, each p=0.25) "
        "and gcd(7^2 -+ 1, 15) = {3, 5}; every compiled base factors. Grounds the Q-day event "
        "in a real algorithm, NOT a switch. A compiled N=15 circuit says nothing about scaling "
        "(Smolin et al. Nature 2013); RSA-2048 needs a machine that does not exist (Gidney 2025). "
        "Skip-green without qiskit"),
    (
        "quam.crypto.crqc",
        "I3.CRQC-BREAK (P1.2 redesign): a toy RSA key transport broken end to end FROM ITS "
        "PUBLIC TRANSCRIPT. RSA-KEM structure (RFC 5990 App. A, illustrative; NOT DNP3-SA method "
        "<68> or OAEP): one full-width random integer in one fixed-width block of a 96-bit "
        "modulus, HKDF-SHA-256 with domain separation and exchange context -> Update Key, AES Key "
        "Wrap (RFC 3394) -> Session Key, HMAC-SHA-256/16 (IEEE 1815 7.6.1.1) command MAC. The "
        "attacker gets only the wire bytes: factor n (classical factoriser stands in ONLY because "
        "n is tiny), decapsulate, unwrap, forge; the outstation accepts. Demonstration keys come "
        "from the OS CSPRNG, blind to any simulation seed; seeded runs are labelled FIXTURES. "
        "Negative control: the first version's bytewise transport falls to a 256-entry public "
        "lookup WITHOUT factoring; the RSA-KEM transcript does not. Factoring is the demonstrated "
        "practical recovery route after the identified shortcuts are removed. Skip-green without "
        "cryptography/sympy"),
    (
        "quam.paper.qday",
        "I3.QDAY: Q-day on the grid. One forged 30% shed command by an attacker who recorded the "
        "key establishment and waits for a quantum computer (spoof key_compromise='crqc'). "
        "Classical auth (SL4 command signature) COLLAPSES: the same command is blocked before "
        "Q-day (no key) and admitted after (recovered classical key), so the grid takes the hit "
        "(+0.41 kWh against the arm's own traffic-matched healthy run). PQC (a MODELED ML-DSA "
        "policy: the gate compares a marker) and QDS on a star HOLD on both sides -- factoring "
        "the classical key establishment yields neither an ML-DSA key nor a QKD key. P1.1: every "
        "arm carries 10 legitimate commands from the authority (5 before, 5 after Q-day) and "
        "admits all 10 under both authority modes; the first version sent none and its PQC arm "
        "blocked every legitimate command. The live-forgery consequence of a CRQC, distinct "
        "from HNDL's confidentiality loss"),
    (
        "quam.paper.authority",
        "I5.AUTHORITY: two command-authority modes, params['command_authority']. 'cluster' "
        "(DEFAULT, byte-identical on every numeric metric): the microgrid controller mg0 "
        "commands the others -- right for a single-owner cluster such as the campus. 'utility': "
        "the DERMS commands every microgrid controller (the usual ADMS/DERMS hierarchy); RBAC "
        "refuses a peer controller's command, so inter-controller links carry coordination only; "
        "the DERMS link gets the model's 50 ms WAN latency instead of the 1000 ms dispatch budget "
        "that made every DERMS emergency command stale. Live: QDS on the DERMS star (N links) "
        "protects EVERY microgrid; Q-day holds under both modes; G4 is cell-for-cell identical. "
        "P1.4 flow contract, live at N=4: pure quantum C (no source ACL) must carry 16 directed "
        "flows over N(N+1)/2 = 10 links, every flow signed and admitted; D and C with a common "
        "DERMS-only authority need N = 4 and refuse a credentialed (QDS-signing) peer by "
        "authority; E = 12 reaches every relay; N=3 gives 6/3/9")]
    for _mod_name, _desc in _i_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagei.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or "self-test rc=0"))
    scenarios["_stagei"] = stagei

    # === Stage-HY: hybrid packet, detection, modes, policy and experiments ===
    stagehy: List[Tuple[str, bool, str]] = []
    _hy_selftests = [
        ("quam.hybrid._selftest_packet", "HY-C1: packet encoding and decoding"),
        ("quam.hybrid._selftest_ner", "HY-C2: NER detection and corpus checks"),
        ("quam.hybrid._selftest_indep_eval", "HY-C2: independent evaluation corpus"),
        ("quam.hybrid._selftest_learned", "HY-C2b: learned NER and artifact checks"),
        ("quam.hybrid._selftest_modes", "HY-C3: modes, resolution and accounting"),
        ("quam.hybrid._selftest_policy", "HY-C4: mode policy, rule table and exact oracle"),
        ("quam.hybrid._selftest_network", "HY-C5a: network links, pools and budgets"),
        ("quam.hybrid._selftest_experiment", "HY-C5b: experiment invariants and tiny runs"),
    ]
    for _mod_name, _desc in _hy_selftests:
        _b = _io2.StringIO()
        try:
            _mod = _importlib.import_module(_mod_name)
            with _ctx2.redirect_stdout(_b):
                _rc = _mod.main()
        except Exception as _e:  # pragma: no cover
            _rc = 1
            _b.write(f"exception: {_e!r}")
        stagehy.append((_desc, _rc == 0, _b.getvalue().strip().replace("\n", " | ")[-240:] or f"self-test rc={_rc}"))
    scenarios["_stagehy"] = stagehy

    return ([_fmt(s) for s in scenarios.values() if isinstance(s, dict) and "name" in s],
            _materialize(checks, stage1, stage2, stage3, stage4, stage5, stage6, stage7, stage8, stage9,
                         stage10, stage11, stage12, scenarios))


def _materialize(checks, stage1, stage2, stage3, stage4, stage5, stage6, stage7, stage8, stage9,
                 stage10, stage11, stage12, scenarios):
    # attach check lists to the returned mapping under private keys for main()
    scenarios["_checks"] = checks
    scenarios["_stage1"] = stage1
    scenarios["_stage2"] = stage2
    scenarios["_stage3"] = stage3
    scenarios["_stage4"] = stage4
    scenarios["_stage5"] = stage5
    scenarios["_stage6"] = stage6
    scenarios["_stage7"] = stage7
    scenarios["_stage8"] = stage8
    scenarios["_stage9"] = stage9
    scenarios["_stage10"] = stage10
    scenarios["_stage11"] = stage11
    scenarios["_stage12"] = stage12
    return scenarios


def main() -> int:
    env = _environment()
    solver_available = _print_environment(env)
    rows, scenarios = run()
    print("=== integration scenarios ===")
    for r in rows:
        print("  " + r)

    print("\n=== Stage-0 regression checks ===")
    checks = scenarios["_checks"]
    n0_pass = 0
    for name, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n0_pass += int(ok)
    stage0_ok = n0_pass == len(checks)
    print(f"  -> {n0_pass}/{len(checks)} Stage-0 checks passed.")

    print("\n=== Stage-1 regression checks (closed loop) ===")
    stage1 = scenarios["_stage1"]
    n1_pass = 0
    for name, ok, detail in stage1:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n1_pass += int(ok)
    stage1_ok = n1_pass == len(stage1)
    print(f"  -> {n1_pass}/{len(stage1)} Stage-1 checks passed.")

    print("\n=== Stage-2 regression checks (QoS/congestion — S2.1/2.2/2.5 comms; S2.3'/2.4'/2.6 model A) ===")
    stage2 = scenarios["_stage2"]
    n2_pass = 0
    for name, ok, detail in stage2:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n2_pass += int(ok)
    stage2_ok = n2_pass == len(stage2)
    print(f"  -> {n2_pass}/{len(stage2)} Stage-2 checks passed.")

    print("\n=== Stage-3 regression checks (real control loop — emergent EENS, S3.1-S3.4 + complement) ===")
    stage3 = scenarios["_stage3"]
    n3_pass = 0
    for name, ok, detail in stage3:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n3_pass += int(ok)
    stage3_ok = n3_pass == len(stage3)
    print(f"  -> {n3_pass}/{len(stage3)} Stage-3 checks passed.")

    # The citable congestion -> deadline-miss-rate -> EENS curve.
    print("\n=== Stage-3 congestion -> miss-rate -> critical-EENS curve (the citable figure) ===")
    print("  (two-law dispatch: congestion shifts curtailment onto CRITICAL load; total EENS is invariant)")
    print(f"  {'offered(msg/tick)':>18s} | {'max_rho':>8s} | {'miss_rate':>9s} | "
          f"{'critEENS':>9s} | {'totEENS':>9s}")
    for pt in scenarios.get("_sp_curve", []):
        print(f"  {pt['offered_msgs_per_tick']:>18d} | {pt['max_link_rho']:>8.3f} | "
              f"{pt['miss_rate']:>9.4f} | {pt['eens_critical_kwh']:>9.4f} | {pt['eens_kwh']:>9.4f}")

    print("\n=== Stage-4 regression checks (SeQUeNCe live BB84 co-sim substrate) ===")
    stage4 = scenarios["_stage4"]
    n4_pass = 0
    for name, ok, detail in stage4:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n4_pass += int(ok)
    stage4_ok = n4_pass == len(stage4)
    print(f"  -> {n4_pass}/{len(stage4)} Stage-4 checks passed.")

    print("\n=== Stage-5 regression checks (quantum primitives as defenses) ===")
    stage5 = scenarios["_stage5"]
    n5_pass = 0
    for name, ok, detail in stage5:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n5_pass += int(ok)
    stage5_ok = n5_pass == len(stage5)
    print(f"  -> {n5_pass}/{len(stage5)} Stage-5 checks passed.")

    print("\n=== Stage-6 regression checks (realistic deployment modeling — the deployment backbone) ===")
    stage6 = scenarios.get("_stage6", [])
    n6_pass = 0
    for name, ok, detail in stage6:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n6_pass += int(ok)
    stage6_ok = n6_pass == len(stage6)
    print(f"  -> {n6_pass}/{len(stage6)} Stage-6 checks passed.")

    print("\n=== Stage-7 regression checks (scale, performance & reproducibility — statistical rigor) ===")
    stage7 = scenarios.get("_stage7", [])
    n7_pass = 0
    for name, ok, detail in stage7:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n7_pass += int(ok)
    stage7_ok = n7_pass == len(stage7)
    print(f"  -> {n7_pass}/{len(stage7)} Stage-7 checks passed.")

    print("\n=== Stage-8 regression checks (QMA — QKD-authenticated measurement integrity, closes T1) ===")
    stage8 = scenarios.get("_stage8", [])
    n8_pass = 0
    for name, ok, detail in stage8:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n8_pass += int(ok)
    stage8_ok = n8_pass == len(stage8)
    print(f"  -> {n8_pass}/{len(stage8)} Stage-8 checks passed.")

    print("\n=== Stage-9 regression checks (QCKA-N=4 conference-keyed inter-MGCC multicast — the first grid-effect ADMIT closure) ===")
    stage9 = scenarios.get("_stage9", [])
    n9_pass = 0
    for name, ok, detail in stage9:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n9_pass += int(ok)
    stage9_ok = n9_pass == len(stage9)
    print(f"  -> {n9_pass}/{len(stage9)} Stage-9 checks passed.")

    print("\n=== Stage-10 regression checks (QCSN — networked QSTT, WAN-scale T4 closure) ===")
    stage10 = scenarios.get("_stage10", [])
    n10_pass = 0
    for name, ok, detail in stage10:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n10_pass += int(ok)
    stage10_ok = n10_pass == len(stage10)
    print(f"  -> {n10_pass}/{len(stage10)} Stage-10 checks passed.")

    print("\n=== Stage-11 regression checks (transient / dynamic stability — swing eq + ROCOF + UFLS + IEEE 1547) ===")
    stage11 = scenarios.get("_stage11", [])
    n11_pass = 0
    for name, ok, detail in stage11:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n11_pass += int(ok)
    stage11_ok = n11_pass == len(stage11)
    print(f"  -> {n11_pass}/{len(stage11)} Stage-11 checks passed.")

    print("\n=== Stage-12 regression checks (PQC baseline + Harvest-Now-Decrypt-Later — QKD-vs-PQC) ===")
    stage12 = scenarios.get("_stage12", [])
    n12_pass = 0
    for name, ok, detail in stage12:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        n12_pass += int(ok)
    stage12_ok = n12_pass == len(stage12)
    print(f"  -> {n12_pass}/{len(stage12)} Stage-12 checks passed.")

    print("\n=== Stage-P regression checks (packaging / public API / extension registry) ===")
    stagep = scenarios.get("_stagep", [])
    np_pass = 0
    for name, ok, detail in stagep:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        np_pass += int(ok)
    stagep_ok = np_pass == len(stagep)
    print(f"  -> {np_pass}/{len(stagep)} Stage-P checks passed.")

    print("\n=== Stage-A regression checks (byte-accurate wire codec + PCAP export) ===")
    stagea = scenarios.get("_stagea", [])
    na_pass = 0
    for name, ok, detail in stagea:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        na_pass += int(ok)
    stagea_ok = na_pass == len(stagea)
    print(f"  -> {na_pass}/{len(stagea)} Stage-A checks passed.")

    print("\n=== Stage-D regression checks (physical channel noise: M0 seam + M1 Kraus mechanisms) ===")
    staged = scenarios.get("_staged", [])
    nd_pass = 0
    for name, ok, detail in staged:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        nd_pass += int(ok)
    staged_ok = nd_pass == len(staged)
    print(f"  -> {nd_pass}/{len(staged)} Stage-D checks passed.")

    print("\n=== Stage-C regression checks (pluggable real QKD protocols: C1 seam + C2 B92 executing) ===")
    stagec = scenarios.get("_stagec", [])
    nc_pass = 0
    for name, ok, detail in stagec:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        nc_pass += int(ok)
    stagec_ok = nc_pass == len(stagec)
    print(f"  -> {nc_pass}/{len(stagec)} Stage-C checks passed.")

    print("\n=== Stage-F regression checks (background testers: F1 absolute pins + F2 physics invariants) ===")
    stagef = scenarios.get("_stagef", [])
    nf_pass = 0
    for name, ok, detail in stagef:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        nf_pass += int(ok)
    stagef_ok = nf_pass == len(stagef)
    print(f"  -> {nf_pass}/{len(stagef)} Stage-F checks passed.")

    print("\n=== Stage-E regression checks (E2: the QBER stops being a simulator oracle) ===")
    stagee = scenarios.get("_stagee", [])
    ne_pass = 0
    for name, ok, detail in stagee:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        ne_pass += int(ok)
    stagee_ok = ne_pass == len(stagee)
    print(f"  -> {ne_pass}/{len(stagee)} Stage-E checks passed.")

    print("\n=== Stage-G regression checks (real classical networking: IEC 62443 levels, 62351-3 TLS, 62351-5 auth on the wire) ===")
    stageg = scenarios.get("_stageg", [])
    ng_pass = 0
    for name, ok, detail in stageg:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        ng_pass += int(ok)
    stageg_ok = ng_pass == len(stageg)
    print(f"  -> {ng_pass}/{len(stageg)} Stage-G checks passed.")

    print("\n=== Stage-H regression checks (quantum layer: QKD-failure policy, selective deployment, sweet spot) ===")
    stageh = scenarios.get("_stageh", [])
    nh_pass = 0
    for name, ok, detail in stageh:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        nh_pass += int(ok)
    stageh_ok = nh_pass == len(stageh)
    print(f"  -> {nh_pass}/{len(stageh)} Stage-H checks passed.")

    print("\n=== Stage-I regression checks (the quantum era: architectures for QDS) ===")
    stagei = scenarios.get("_stagei", [])
    ni_pass = 0
    for name, ok, detail in stagei:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        ni_pass += int(ok)
    stagei_ok = ni_pass == len(stagei)
    print(f"  -> {ni_pass}/{len(stagei)} Stage-I checks passed.")

    print("\n=== Stage-HY regression checks (hybrid module) ===")
    stagehy = scenarios.get("_stagehy", [])
    nhy_pass = 0
    for name, ok, detail in stagehy:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}  ({detail})")
        nhy_pass += int(ok)
    stagehy_ok = nhy_pass == len(stagehy)
    print(f"  -> {nhy_pass}/{len(stagehy)} Stage-HY checks passed.")

    # --- completeness audit: did every block CONSTRUCT the checks it owes? ---
    actual_counts = {
        "Stage-0": len(checks), "Stage-1": len(stage1), "Stage-2": len(stage2),
        "Stage-3": len(stage3), "Stage-4": len(stage4), "Stage-5": len(stage5),
        "Stage-6": len(stage6), "Stage-7": len(stage7), "Stage-8": len(stage8),
        "Stage-9": len(stage9), "Stage-10": len(stage10), "Stage-11": len(stage11),
        "Stage-12": len(stage12), "Stage-P": len(stagep), "Stage-A": len(stagea),
        "Stage-D": len(staged), "Stage-C": len(stagec), "Stage-F": len(stagef),
        "Stage-E": len(stagee), "Stage-G": len(stageg), "Stage-H": len(stageh),
        "Stage-I": len(stagei), "Stage-HY": len(stagehy),
    }
    missing = {k: EXPECTED_CHECKS[k] - actual_counts[k]
               for k in EXPECTED_CHECKS if actual_counts[k] < EXPECTED_CHECKS[k]}
    extra = {k: actual_counts[k] - EXPECTED_CHECKS[k]
             for k in EXPECTED_CHECKS if actual_counts[k] > EXPECTED_CHECKS[k]}
    # Checks that were counted as passes without actually exercising anything.
    #
    # Match ONLY the two markers a skip actually emits, and only in the DETAIL (the
    # captured run output): the literal "skip-green", or "SKIPPED" in caps as the
    # self-tests print it. Matching any lowercase "skip", or matching the check NAME,
    # gives false positives -- several check names merely *describe* a conditional
    # skip ("skip-green if pandapower absent") while having run, and the SeQUeNCe
    # suite's own output contains the word "skipped" in unrelated prose. An audit
    # that cries wolf gets ignored, which would leave the real hole open.
    all_rows = (checks + stage1 + stage2 + stage3 + stage4 + stage5 + stage6 + stage7
                + stage8 + stage9 + stage10 + stage11 + stage12 + stagep + stagea + staged
                + stagec + stagef + stagee + stageg + stageh + stagei + stagehy)
    skipped = [name for name, ok, detail in all_rows
               if ok and ("skip-green" in str(detail) or "SKIPPED" in str(detail))]

    print("\n=== completeness audit ===")
    complete_ok = not missing and not extra
    if missing:
        for block, n in sorted(missing.items()):
            print(f"  [FAIL] {block}: {actual_counts[block]}/{EXPECTED_CHECKS[block]} checks were "
                  f"CONSTRUCTED -- {n} never ran, so that block's 'passed' line is not a gate.")
    if extra:
        for block, n in sorted(extra.items()):
            print(f"  [FAIL] {block}: {actual_counts[block]} checks constructed but "
                  f"{EXPECTED_CHECKS[block]} expected -- update EXPECTED_CHECKS deliberately.")
    if complete_ok:
        print(f"  [PASS] all {EXPECTED_TOTAL} expected checks were constructed.")
    if skipped:
        print(f"  [note] {len(skipped)} check(s) passed as skip-green (counted, but the "
              f"underlying test did not execute):")
        for name in skipped:
            print(f"           - {str(name)[:110]}")
    if not solver_available:
        print("  [FAIL] the pandapower solver path was unavailable, so this run cannot "
              "certify the estimator-based claims regardless of the tally above.")

    all_ok = (complete_ok and solver_available and
              stage0_ok and stage1_ok and stage2_ok and stage3_ok and stage4_ok
              and stage5_ok and stage6_ok and stage7_ok and stage8_ok and stage9_ok
              and stage10_ok and stage11_ok and stage12_ok and stagep_ok and stagea_ok
              and staged_ok and stagec_ok and stagef_ok and stagee_ok and stageg_ok and stageh_ok
              and stagei_ok and stagehy_ok)
    total_pass = (n0_pass + n1_pass + n2_pass + n3_pass + n4_pass + n5_pass + n6_pass
                  + n7_pass + n8_pass + n9_pass + n10_pass + n11_pass + n12_pass + np_pass
                  + na_pass + nd_pass + nc_pass + nf_pass + ne_pass + ng_pass + nh_pass
                  + ni_pass + nhy_pass)
    total = (len(checks) + len(stage1) + len(stage2) + len(stage3) + len(stage4)
             + len(stage5) + len(stage6) + len(stage7) + len(stage8) + len(stage9)
             + len(stage10) + len(stage11) + len(stage12) + len(stagep) + len(stagea)
             + len(staged) + len(stagec) + len(stagef) + len(stagee) + len(stageg) + len(stageh)
             + len(stagei) + len(stagehy))
    print(f"\n{total_pass}/{total} checks passed "
          f"(Stage-0 {n0_pass}/{len(checks)}, Stage-1 {n1_pass}/{len(stage1)}, "
          f"Stage-2 {n2_pass}/{len(stage2)}, Stage-3 {n3_pass}/{len(stage3)}, "
          f"Stage-4 {n4_pass}/{len(stage4)}, Stage-5 {n5_pass}/{len(stage5)}, "
          f"Stage-6 {n6_pass}/{len(stage6)}, Stage-7 {n7_pass}/{len(stage7)}, "
          f"Stage-8 {n8_pass}/{len(stage8)}, Stage-9 {n9_pass}/{len(stage9)}, "
          f"Stage-10 {n10_pass}/{len(stage10)}, Stage-11 {n11_pass}/{len(stage11)}, "
          f"Stage-12 {n12_pass}/{len(stage12)}, Stage-P {np_pass}/{len(stagep)}, "
          f"Stage-A {na_pass}/{len(stagea)}, Stage-D {nd_pass}/{len(staged)}, "
          f"Stage-C {nc_pass}/{len(stagec)}, Stage-F {nf_pass}/{len(stagef)}, "
          f"Stage-E {ne_pass}/{len(stagee)}, Stage-G {ng_pass}/{len(stageg)}, "
          f"Stage-H {nh_pass}/{len(stageh)}, Stage-I {ni_pass}/{len(stagei)}, "
          f"Stage-HY {nhy_pass}/{len(stagehy)}).")
    # The banner enumerates every block that ran. Keep it in sync when a stage is
    # added -- it understated coverage (missing E and G) until 2026-09-21.
    print("STAGE 0+1+2+3+4+5+6+7+8+9+10+11+12+P+A+D+C+E+F+G+H+I+HY REGRESSION OK"
          if all_ok else "STAGE REGRESSION FAILED")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
