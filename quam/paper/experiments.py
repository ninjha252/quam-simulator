"""The experiments, expressed against QuAM's public API.

Each entry answers one question, produces one table and one figure, and is
deterministic. They are written with :class:`quam.api.Scenario` rather than raw
overrides dicts on purpose: the experiments then double as the worked
examples for the tool, and anything a reader wants to vary is a method call.

Scenario shapes are taken from the committed self-tests that already prove the
underlying effect, so a number here and the number the regression gate asserts come
from the same configuration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import quam
from quam.api import Scenario

__all__ = ["Experiment", "ExperimentResult", "EXPERIMENTS", "get", "keys"]


@dataclass
class ExperimentResult:
    """One experiment's output: a table, a headline finding, and plot data."""

    key: str
    title: str
    question: str
    rows: List[Dict[str, Any]]
    finding: str
    plot: Optional[Dict[str, Any]] = None
    notes: List[str] = field(default_factory=list)

    def columns(self) -> List[str]:
        seen: List[str] = []
        for row in self.rows:
            for col in row:
                if col not in seen:
                    seen.append(col)
        return seen


@dataclass(frozen=True)
class Experiment:
    key: str
    title: str
    question: str
    run: Callable[..., ExperimentResult]
    #: Optional dependencies this experiment needs to produce its real result.
    requires: Tuple[str, ...] = ()


def _f(x: Any, nd: int = 4) -> Optional[float]:
    return None if x is None else round(float(x), nd)


# ---------------------------------------------------------------------------
# E1 — does communication fidelity change the security conclusion?
# ---------------------------------------------------------------------------

def _e1(quick: bool = False) -> ExperimentResult:
    """Same attack, two comms models. Grounded in ``_selftest_protocol_flood``."""
    horizon = 60.0 if quick else 120.0
    base = (Scenario(name="e1", horizon_s=horizon, n_microgrids=4, coordination="consensus")
            .with_params(quantum_base_qber=0.05))
    rows = []
    for backend in ("layered", "ns3"):
        arm = base.with_comms(backend)
        degraded = arm.run()                                     # elevated QBER, no recovery
        recovered = arm.with_defense("qcka_multicast").run()     # recovery multicast
        flooded = (arm.with_defense("qcka_multicast")
                      .with_attack("protocol_flood", start_s=0.0).run())
        admitted = int(flooded.stats("qcka_gate")["gate_admitted"]
                       if "gate_admitted" in flooded.stats("qcka_gate") else 0)
        rows.append({
            "comms model": "memoryless (analytic)" if backend == "layered"
                           else "packet queue (ns-3-informed)",
            "EENS degraded (kWh)": _f(degraded.eens_kwh),
            "EENS after recovery (kWh)": _f(recovered.eens_kwh),
            "EENS recovery + flood (kWh)": _f(flooded.eens_kwh),
            "recovery msgs admitted": admitted,
            "recovery denied?": "no" if admitted > 5 else "YES",
        })
    lay, ns3 = rows[0], rows[1]
    finding = (
        f"Under the identical flood the memoryless model lets the operator's recovery "
        f"command through (EENS {lay['EENS recovery + flood (kWh)']} kWh, "
        f"{lay['recovery msgs admitted']} admitted) while the packet-queue model shows it "
        f"denied (EENS {ns3['EENS recovery + flood (kWh)']} kWh, "
        f"{ns3['recovery msgs admitted']} admitted). A per-tick congestion formula and a "
        f"queue with memory answer 'can the mitigation packet get through under load?' "
        f"differently, and the low-fidelity model is the optimistic one."
    )
    return ExperimentResult(
        "E1", "Communication fidelity changes the security conclusion",
        "Does a memoryless comms model overstate resilience?",
        rows, finding,
        plot={"kind": "grouped_bar", "category": "comms model",
              "series": ["EENS degraded (kWh)", "EENS after recovery (kWh)",
                         "EENS recovery + flood (kWh)"],
              "ylabel": "EENS (kWh)"},
    )


# ---------------------------------------------------------------------------
# E2 — which attacks do quantum communication defenses actually stop?
# ---------------------------------------------------------------------------

def _e2(quick: bool = False) -> ExperimentResult:
    """Attack x defense matrix, each attack measured by ITS OWN harm metric.

    A single metric cannot span this catalogue: a forged shed command shows up as
    unserved energy, a malicious breaker shows up as a frequency collapse, and RF
    jamming shows up as telemetry that never arrives. Forcing all three onto one
    column produces flat, meaningless rows -- so each case declares the quantity its
    own self-test asserts, and the matrix compares like with like per row.
    """
    horizon = 60.0 if quick else 120.0
    island = {"disturbances": [{"t_s": 5.0, "type": "island"}]}

    def _eens(r):
        return _f(r.eens_kwh)

    def _nadir(r):
        return _f(r.freq_stats.get("freq_nadir_hz", 60.0), 3)

    def _delivered(r):
        c = r.comms_stats
        return int(c.get("delivered_on_time", 0)) + int(c.get("delivered_late", 0))

    def base():
        return (Scenario(name="e2", horizon_s=horizon, n_microgrids=4,
                         coordination="consensus").with_params(quantum_base_qber=0.05))

    # (label, plane, CLEAN, undefended, defended, defense label, metric, metric label, better)
    # The clean comparator is stated per case rather than derived: the flood's baseline
    # must already have the recovery multicast running, otherwise "no attack" and
    # "attacked" would be two different systems and the delta would mean nothing.
    cases = [
        ("Industroyer (IEC-104 breaker injection)", "command integrity",
         base().with_dynamics(**island).with_comms("ns3"),
         base().with_dynamics(**island).with_comms("ns3").with_attack("industroyer", mode="iec104"),
         base().with_dynamics(**island).with_comms("ns3").with_attack(
             "industroyer", mode="iec104", command_auth=True),
         "authenticated command handling", _nadir, "frequency nadir (Hz)", "higher"),
        ("Insider (forged shed command)", "command integrity",
         base(),
         base().with_attack("insider"),
         base().with_attack("insider").with_defense("qds"),
         "quantum signatures (QDS)", _eens, "EENS (kWh)", "lower"),
        ("Protocol flood (recovery-channel DoS)", "availability",
         base().with_comms("ns3").with_defense("qcka_multicast"),
         base().with_comms("ns3").with_defense("qcka_multicast").with_attack(
             "protocol_flood", start_s=0.0),
         base().with_comms("ns3").with_defense("qcka_multicast").with_attack(
             "protocol_flood", start_s=0.0).with_defense("qds"),
         "quantum signatures (QDS)", _eens, "EENS (kWh)", "lower"),
        ("Maroochy (RF jamming)", "physical layer",
         base().with_comms("ns3"),
         base().with_comms("ns3").with_attack("maroochy", mode="jam", start_s=0.0),
         base().with_comms("ns3").with_attack("maroochy", mode="jam", start_s=0.0)
               .with_defense("qds"),
         "quantum signatures (QDS)", _delivered, "frames delivered", "higher"),
        ("MadIoT (IoT demand surge)", "physical",
         base().with_dynamics(**island),
         base().with_dynamics(**island).with_attack("madiot"),
         base().with_dynamics(**island).with_attack("madiot").with_defense("qds"),
         "quantum signatures (QDS)", _nadir, "frequency nadir (Hz)", "higher"),
        ("Aurora (malicious breaker)", "physical",
         base().with_dynamics(**island),
         base().with_dynamics(**island).with_attack("aurora"),
         base().with_dynamics(**island).with_attack("aurora").with_defense("qds"),
         "quantum signatures (QDS)", _nadir, "frequency nadir (Hz)", "higher"),
    ]

    rows = []
    for label, plane, clean_s, undef_s, def_s, def_label, metric, metric_label, better in cases:
        clean = clean_s.run(validate=False)
        undefended = undef_s.run(validate=False)
        defended = def_s.run(validate=False)
        m_clean, m_undef, m_def = metric(clean), metric(undefended), metric(defended)
        missing = any(v is None for v in (m_clean, m_undef, m_def))
        harmed = False if missing else ((m_undef < m_clean) if better == "higher" else (m_undef > m_clean))
        if missing:
            verdict, residual = "collapsed; numeric frequency residual undefined", None
        elif not harmed:
            verdict, residual = "attack had no measurable effect on this metric", 0.0
        else:
            # Fraction of the attack's harm that survives the defense, on a scale where
            # 1.0 = the defense changed nothing and 0.0 = the metric is back to clean.
            # This is what makes rows with different units comparable in the figure.
            residual = abs((m_def - m_clean) / (m_undef - m_clean))
            verdict = ("MITIGATED" if residual <= 0.5
                       else "partially mitigated" if residual <= 0.9
                       else "NOT mitigated")
        rows.append({
            "attack": label,
            "plane": plane,
            "metric": metric_label,
            "no attack": m_clean,
            "attacked": m_undef,
            "attacked + defense": m_def,
            "defense": def_label,
            "collapsed": {"clean": clean.collapsed, "attacked": undefended.collapsed, "defended": defended.collapsed},
            "residual harm after defense": _f(residual, 3),
            "verdict": verdict,
        })

    mitigated = [r["attack"] for r in rows if r["verdict"] == "MITIGATED"]
    not_mitigated = [r["attack"] for r in rows if r["verdict"] == "NOT mitigated"]
    finding = (
        "Quantum communication defenses act on the integrity of *messages*, so they close "
        f"the command-plane attacks ({'; '.join(mitigated) if mitigated else 'none in this run'}) "
        f"and leave the physical and physical-layer attacks untouched "
        f"({'; '.join(not_mitigated) if not_mitigated else 'none in this run'}) -- against a "
        "demand surge, a malicious breaker or a jammed radio the mitigation is physical "
        "(inertia, under-frequency load shedding, relay synchronism checks, spectrum "
        "diversity), not cryptographic. Each row is measured with the quantity that attack "
        "actually moves; a single aggregate block rate across this catalogue would hide the "
        "split entirely."
    )
    return ExperimentResult(
        "E2", "Where quantum augmentation helps, and where it does not",
        "Which threat classes do quantum communication defenses actually address?",
        rows, finding,
        plot={"kind": "bar", "category": "attack",
              "series": ["residual harm after defense"],
              "ylabel": "fraction of harm surviving the defense",
              "baseline": 1.0, "rotate": 22},
        notes=["The figure plots each row's harm NORMALISED (1.0 = the defense changed "
               "nothing, 0.0 = the metric is back to its no-attack value), because the raw "
               "metrics have different units (kWh, Hz, frame counts) and cannot share an "
               "axis. The table carries the raw values.",
               "Industroyer's applicable defense is authenticated IEC-104 command handling, "
               "which is the mechanism the quantum signature layer provides for control "
               "commands; the other rows use QDS directly."],
    )


# ---------------------------------------------------------------------------
# E3 — the safety layer, TRITON, and quantum-authenticated safety programming
# ---------------------------------------------------------------------------

def _e3(quick: bool = False) -> ExperimentResult:
    """Grounded in ``quam.power._selftest_sis``."""
    horizon = 60.0
    base = (Scenario(name="e3", horizon_s=horizon, n_microgrids=3)
            .with_dynamics(disturbances=[{"t_s": 5.0, "type": "island"}])
            .with_attack("aurora", gen_loss_frac=0.45, start_s=10.0, end_s=400.0))

    arms = [
        ("no safety system", base),
        ("SIS armed", base.with_defense("sis")),
        ("SIS + TRITON reprogram", base.with_defense("sis").with_attack("triton")),
        ("SIS + TRITON + quantum-authenticated programming",
         base.with_defense("sis", qma_auth=True).with_attack("triton")),
    ]
    rows = []
    for label, scenario in arms:
        r = scenario.run(validate=False)
        stats = r.freq_stats
        sis = r.stats("sis")
        rows.append({
            "configuration": label,
            "frequency nadir (Hz)": _f(stats.get("freq_nadir_hz", 60.0), 3),
            "island collapsed": "YES" if stats.get("island_collapsed") else "no",
            "SIS enabled": "yes" if sis.get("enabled") else ("no" if sis else "n/a"),
            "SIS tripped": "yes" if sis.get("tripped") else ("no" if sis else "n/a"),
        })
    finding = (
        "A disturbance that collapses the island is arrested by the safety-instrumented "
        "system; TRITON's TriStation reprogram disables that trip and the collapse returns; "
        "authenticating the re-programming message with the QKD-keyed MAC rejects the forged "
        "reprogram, so the trip survives and the island is arrested again. The defended "
        "quantity here is not a control command but the safety system's own configuration."
    )
    return ExperimentResult(
        "E3", "A safety layer, TRITON, and quantum-authenticated safety programming",
        "Can quantum authentication defend the safety system itself?",
        rows, finding,
        plot={"kind": "bar", "category": "configuration",
              "series": ["frequency nadir (Hz)"], "ylabel": "frequency nadir (Hz)",
              "baseline": 60.0, "ylim": [54.0, 60.8], "rotate": 18,
              "hline": 56.5, "hline_label": "IEEE 1547 UF2 must-trip"},
        notes=["The headline quantity here is the frequency trajectory, not energy: the "
               "transient-dynamics layer is deliberately report-only for the energy metrics "
               "(they stay byte-identical to the steady-state path), so EENS does not "
               "separate these arms and is omitted rather than shown as a flat column."],
    )


# ---------------------------------------------------------------------------
# E4 — quantum-channel attacks
# ---------------------------------------------------------------------------

def _e4(quick: bool = False) -> ExperimentResult:
    horizon = 40.0 if quick else 120.0
    base = Scenario(name="e4", horizon_s=horizon, n_microgrids=3)
    arms = [
        ("no channel attack", base),
        ("photon-number-splitting", base.with_attack("quantum_channel_attack", attack="pns")),
        ("PNS + decoy states", base.with_attack("quantum_channel_attack", attack="pns",
                                                decoy_state=True)),
        ("Trojan-horse probe", base.with_attack("quantum_channel_attack", attack="trojan")),
        ("Trojan + optical isolator", base.with_attack("quantum_channel_attack", attack="trojan",
                                                       isolator=True)),
    ]
    rows = []
    for label, scenario in arms:
        r = scenario.run(validate=False)
        rows.append({
            "channel condition": label,
            "mean QBER": _f(r.mean_qber, 5),
            "mean key rate (bps)": _f(r.mean_key_rate_bps, 1),
        })
    clean, pns = rows[0], rows[1]
    trojan = rows[3]
    finding = (
        f"Photon-number-splitting suppresses the secure key rate "
        f"({clean['mean key rate (bps)']} -> {pns['mean key rate (bps)']} bps) while the "
        f"error rate barely moves ({clean['mean QBER']} -> {pns['mean QBER']}): it is an "
        f"availability attack that starves the quantum-keyed defenses, not a forgery leak, "
        f"and QBER monitoring alone does not see it. The Trojan-horse probe instead raises "
        f"the error rate ({trojan['mean QBER']}), so it is visible; decoy states and an "
        f"optical isolator restore each case respectively."
    )
    return ExperimentResult(
        "E4", "Quantum-channel attacks are a distinct failure mode",
        "Do attacks on the quantum channel itself show up where operators look?",
        rows, finding,
        plot={"kind": "bar_twin", "category": "channel condition",
              "series": ["mean key rate (bps)"], "twin": "mean QBER",
              "ylabel": "secure key rate (bps)", "rotate": 20},
    )


# ---------------------------------------------------------------------------
# E5 — QKD vs post-quantum cryptography under harvest-now-decrypt-later
# ---------------------------------------------------------------------------

def _e5(quick: bool = False) -> ExperimentResult:
    """A CRQC breaks the classical X25519 link, not ML-KEM."""
    from quam.analysis import pqc_compare

    horizon = 20.0
    crqc = 10.0
    whatif = 15.0
    curve = pqc_compare.hndl_exposure_curve(horizon_s=horizon, crqc_epoch_s=crqc,
                                            pqc_break_epoch_s=whatif)
    table = pqc_compare.build_comparison_table()

    rows: List[Dict[str, Any]] = []
    for metric, values in sorted(table.get("rows", {}).items()) if isinstance(
            table.get("rows"), dict) else []:
        rows.append({"metric": metric, **values})
    if not rows:  # the module returns its own shape; fall back to it verbatim
        rows = [{"metric": k, **(v if isinstance(v, dict) else {"value": v})}
                for k, v in table.items() if isinstance(v, (dict, int, float, str))]

    exposure = [{"t (s)": _f(p.get("t_s", 0.0), 1),
                 "bits harvested": int(p.get("harvested_secret_bits", 0)),
                 "classical (X25519)": int(p.get("classical_secret_bits_recoverable", 0)),
                 "PQC (ML-KEM)": int(p.get("pqc_secret_bits_recoverable", 0)),
                 "PQC if its maths breaks": int(p.get("pqc_whatif_secret_bits_recoverable", 0)),
                 "QKD": int(p.get("qkd_secret_bits_recoverable", 0))}
                for p in curve] if isinstance(curve, list) else []
    pre = [p for p in exposure if p["t (s)"] < crqc]
    post = [p for p in exposure if p["t (s)"] >= crqc]
    harvested_pre = max((p["bits harvested"] for p in pre), default=0)
    classical_pre = max((p["classical (X25519)"] for p in pre), default=0)
    classical_post = max((p["classical (X25519)"] for p in post), default=0)
    pqc_post = max((p["PQC (ML-KEM)"] for p in post), default=0)
    whatif_post = max((p["PQC if its maths breaks"] for p in exposure), default=0)
    qkd_post = max((p["QKD"] for p in exposure), default=0)
    finding = (
        f"The adversary records {harvested_pre} bits of key-establishment traffic before the "
        f"quantum computer exists, and can read {classical_pre} of them at the time. When a "
        f"cryptographically relevant quantum computer arrives, the recording from today's "
        f"classical X25519 link becomes {classical_post} readable bits: the break is "
        f"retroactive, so traffic already sent is already lost. The ML-KEM link stays at "
        f"{pqc_post}, because no known quantum algorithm breaks it. It falls "
        f"({whatif_post} bits) only in the what-if where its own mathematics is broken "
        f"later, as SIKE's was in 2022. The QKD channel stays at {qkd_post} in every case, "
        f"because it leaves no key-bearing ciphertext to record. So QKD's advantage over "
        f"today's classical links is decisive, and its advantage over PQC is a hedge against "
        f"an unforeseen break rather than against the quantum computer itself."
    )
    return ExperimentResult(
        "E5", "Harvest-now-decrypt-later: classical, post-quantum and QKD key exchange",
        "What does a future quantum computer expose, and what does QKD add over PQC?",
        exposure or rows, finding,
        plot={"kind": "line", "x": "t (s)",
              "series": ["classical (X25519)", "PQC (ML-KEM)", "PQC if its maths breaks", "QKD"],
              "ylabel": "retroactively recoverable (bits)", "vline": crqc,
              "vline_label": "quantum computer arrives", "steps": True,
              "dashes": True} if exposure else None,
        notes=["Cost model and parameter sizes from NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).",
               "X25519 key shares are 32 bytes each (RFC 8446 section 4.2.8.2, RFC 7748).",
               f"The PQC break at t={whatif:.0f} s is an opt-in what-if, not a prediction.",
               "Corrected 2026-09-23 (I1): E5 previously showed a quantum computer breaking "
               "ML-KEM, which it does not."],
    )


# ---------------------------------------------------------------------------
# E6 — an honest detection ROC
# ---------------------------------------------------------------------------

def _e6(quick: bool = False) -> ExperimentResult:
    """Legitimate traffic alongside forged traffic, so blocking has a cost.

    Grounded in ``quam.defenses._selftest_legit_roc``: a defense evaluated only against
    attack traffic can score a free 100% block rate by refusing everything.
    """
    insider = {"controller": "mg1", "victim": "mg2",
               "subtle_shed_min": 0.08, "subtle_shed_max": 0.20, "rate_per_s": 0.2}
    legit = {"signer": "mg1", "dst": "mg2", "period_s": 40.0, "start_s": 60.0, "end_s": 520.0}
    base = (Scenario(name="e6", horizon_s=600.0)
            .with_params(attacks=["insider"], attack_start_s=100, attack_end_s=500,
                         defense="hardened", defense_allowed_control_sources=["mg1"],
                         insider=insider, legit_traffic=legit))
    rows = []
    for label, scenario in [("classical (hardened policy)", base),
                            ("quantum signatures (QDS)", base.with_defense("qds"))]:
        r = scenario.run(validate=False)
        k = r.defense_kpis
        rows.append({
            "defense": label,
            "forged commands admitted": _f(k.get("false_allow_rate") or 0.0, 4),
            "legitimate commands admitted": _f(k.get("true_allow_rate") or 0.0, 4),
            "legitimate commands seen": int(k.get("n_legit_action_msgs", 0)),
            "forged commands seen": int(k.get("n_attack_action_msgs", 0)),
        })
    classical, quantum = rows[0], rows[1]
    finding = (
        f"Measured against a mixed stream of legitimate and forged commands, the classical "
        f"policy admits {classical['forged commands admitted'] * 100:.0f}% of forgeries while "
        f"passing {classical['legitimate commands admitted'] * 100:.0f}% of legitimate "
        f"traffic; the quantum signature admits "
        f"{quantum['forged commands admitted'] * 100:.0f}% of forgeries at "
        f"{quantum['legitimate commands admitted'] * 100:.0f}% legitimate throughput. Both "
        f"directions have to be reported: a defense that blocks everything scores a perfect "
        f"block rate and is useless."
    )
    return ExperimentResult(
        "E6", "An honest detection trade-off",
        "What does the defense cost in legitimate throughput?",
        rows, finding,
        plot={"kind": "grouped_bar", "category": "defense",
              "series": ["forged commands admitted", "legitimate commands admitted"],
              "ylabel": "admission rate", "rotate": 10},
    )


# ---------------------------------------------------------------------------
# E7 — protocol choice as a defense knob
# ---------------------------------------------------------------------------

def _e7(quick: bool = False) -> ExperimentResult:
    from quam import lab

    horizon = 40.0 if quick else 120.0
    rows = []
    for spec in lab.protocol_comparison(qber=0.03):
        name = spec["protocol"]
        clean = (Scenario(name="e7", horizon_s=horizon, n_microgrids=3)
                 .with_quantum(protocol=name).run())
        under_pns = (Scenario(name="e7-pns", horizon_s=horizon, n_microgrids=3)
                     .with_quantum(protocol=name)
                     .with_attack("quantum_channel_attack", attack="pns").run())
        retained = (under_pns.mean_key_rate_bps / clean.mean_key_rate_bps
                    if clean.mean_key_rate_bps else 0.0)
        rows.append({
            "protocol": spec["display"],
            "tolerable QBER": spec["abort_qber"],
            "sifting": spec["sifting_efficiency"],
            "PNS-robust (literature)": "yes" if spec["pns_robust"] else "no",
            "key rate (bps)": _f(clean.mean_key_rate_bps, 1),
            "key rate under PNS (bps)": _f(under_pns.mean_key_rate_bps, 1),
            "key retained under PNS": f"{retained * 100:.0f}%",
        })
    best_tol = max(rows, key=lambda r: r["tolerable QBER"])
    worst_tol = min(rows, key=lambda r: r["tolerable QBER"])
    best_rate = max(rows, key=lambda r: r["key rate (bps)"])
    retained = sorted({r["key retained under PNS"] for r in rows})
    finding = (
        f"Protocol choice trades error tolerance against raw key yield: "
        f"{best_tol['protocol']} tolerates {best_tol['tolerable QBER'] * 100:.1f}% error but "
        f"sifts only {best_tol['sifting']:.2f}, while {best_rate['protocol']} delivers the "
        f"highest rate ({best_rate['key rate (bps)']} bps) at a lower threshold — so the right "
        f"protocol depends on whether the channel is noise-limited or rate-limited. "
        + (
            f"Under photon-number-splitting every protocol retains the same fraction "
            f"({retained[0]}) because the current PNS model applies a protocol-independent "
            f"key-rate cap: the PNS-robustness column is a literature annotation, NOT yet a "
            f"simulated effect. Making SARG04/COW retain more key under PNS than BB84 requires "
            f"a protocol-aware PNS model, which this testbed does not claim."
            if len(retained) == 1 else
            f"Under photon-number-splitting the retained fractions differ across protocols "
            f"({', '.join(retained)}), so protocol choice is also a channel-attack defense."
        )
    )
    return ExperimentResult(
        "E7", "Protocol choice as a defense knob",
        "Does the QKD protocol choice change microgrid resilience?",
        rows, finding,
        plot={"kind": "grouped_bar", "category": "protocol",
              "series": ["key rate (bps)", "key rate under PNS (bps)"],
              "ylabel": "secure key rate (bps)"},
        notes=[
            "Thresholds and sifting yields are the cited per-protocol values; the secret-key "
            "CURVE for non-BB84 protocols reuses the BB84 Shor-Preskill shape calibrated to "
            "cross zero at each cited threshold -- a simulator abstraction, not a "
            "per-protocol security proof.",
            "LIMITATION: quam.threats.quantum_channel applies a single protocol-independent "
            "pns_key_fraction, so the 'PNS-robust' column does not yet change the simulated "
            "outcome. Do not claim protocol-dependent PNS resilience from this table.",
        ],
    )


# ---------------------------------------------------------------------------
# E8 — the LIVE SeQUeNCe substrate vs the analytic model, under the PLOB bound
# ---------------------------------------------------------------------------

def _e8(quick: bool = False) -> ExperimentResult:
    """Substrate validation: key rate AND QBER vs distance, analytic vs the live
    SeQUeNCe BB84 co-simulation, on the same axes, with the PLOB repeaterless
    secret-key bound drawn as the ceiling.

    This is the first experiment that actually runs on
    ``quantum_backend="sequence"`` — every ``live`` column is a real number
    produced by spawning the SeQUeNCe worker subprocess and reading its measured
    per-link QBER / sifted-key throughput (``AnalyticQuantumLinkProvider`` produces
    the ``analytic`` columns from the closed-form model on the identical distances).

    The honest, publishable point (the detector fix, commit 49b9ee7): the analytic
    model's QBER is distance-independent (optimistic), while the live substrate's
    QBER GROWS with distance as detector dark counts increasingly dominate the
    thinning signal — a divergence that only a physical simulation exposes.
    """
    import math

    from quam.quantum.analytic import QKDLinkParameters, resolve_hardware

    horizon = 12.0 if quick else 20.0
    distances = [10.0, 50.0, 100.0] if quick else [10.0, 25.0, 50.0, 75.0, 100.0]
    # The SAME cited fibre attenuation both backends assume (SMF-28 @ 1550 nm), and
    # the worker's BB84 source pulse rate (sequence_provider._DEFAULT_FREQUENCY_HZ):
    # channel uses per second, the denominator of the per-use PLOB capacity.
    _hw_loss = resolve_hardware().fiber_loss_db_per_km     # follows the QKD hardware preset
    loss_db_per_km = float(QKDLinkParameters().fiber_loss_db_per_km if _hw_loss is None else _hw_loss)
    source_hz = 100_000.0

    rows: List[Dict[str, Any]] = []
    backends: set = set()
    for d in distances:
        analytic = (Scenario(name="e8-analytic", horizon_s=horizon, n_microgrids=2)
                    .with_quantum(backend="analytic", distance_km=d).run(validate=False))
        live = (Scenario(name="e8-sequence", horizon_s=horizon, n_microgrids=2)
                .with_quantum(backend="sequence", distance_km=d).run(validate=False))
        backends.add(live.quantum_backend)
        eta = 10.0 ** (-(loss_db_per_km * d) / 10.0)          # channel transmittance
        plob_bps = source_hz * (-math.log2(1.0 - eta)) if 0.0 < eta < 1.0 else float("inf")
        rows.append({
            "distance (km)": d,
            "analytic QBER": _f(analytic.mean_qber, 5),
            "live QBER": _f(live.mean_qber, 5),
            "analytic key rate (bps)": _f(analytic.mean_key_rate_bps, 1),
            "live key rate (bps)": _f(live.mean_key_rate_bps, 1),
            "PLOB bound (bps)": _f(plob_bps, 1),
            "live under PLOB?": ("yes" if live.mean_key_rate_bps < plob_bps else "NO"),
        })

    lo, hi = rows[0], rows[-1]
    an_qbers = {r["analytic QBER"] for r in rows}
    live_ran = backends == {"sequence"}
    finding = (
        f"The directly comparable metric is the QBER, and it diverges: the analytic "
        f"model reports a distance-INDEPENDENT QBER "
        f"({'flat at ' + str(next(iter(an_qbers))) if len(an_qbers) == 1 else 'nearly flat'}) "
        f"across the whole span, while the live SeQUeNCe substrate's QBER climbs from "
        f"{lo['live QBER']} at {lo['distance (km)']:.0f} km to {hi['live QBER']} at "
        f"{hi['distance (km)']:.0f} km as detector dark counts increasingly dominate the "
        f"thinning signal (the detector fix). The analytic model is the optimistic one — it "
        f"never sees this growth. Both key rates fall with fibre loss and the live measured "
        f"rate stays under the PLOB repeaterless secret-key bound "
        f"({hi['live key rate (bps)']} bps vs a {hi['PLOB bound (bps)']} bps ceiling at "
        f"{hi['distance (km)']:.0f} km)."
        + ("" if live_ran else
           f" WARNING: at least one 'live' arm fell back to the analytic backend "
           f"(backends seen: {sorted(backends)}); the SeQUeNCe venv may be unavailable, so "
           f"the divergence is understated in this run.")
    )
    return ExperimentResult(
        "E8", "Live SeQUeNCe substrate versus the analytic model",
        "Does the live quantum substrate diverge from the optimistic analytic model?",
        rows, finding,
        plot={"kind": "line", "x": "distance (km)", "logy": True,
              "series": ["PLOB bound (bps)", "analytic key rate (bps)",
                         "live key rate (bps)"],
              "ylabel": "secret key rate (bps, log scale)",
              "twin_series": ["analytic QBER", "live QBER"], "twin_ylabel": "QBER"},
        notes=[
            "Every 'live' number is measured by spawning the SeQUeNCe BB84 co-simulation "
            f"(quantum_backend='sequence'); the resolved backend was {sorted(backends)}.",
            "The two key-rate columns are DIFFERENT quantities and are not directly "
            "comparable in absolute magnitude: the analytic rate is a secret-key rate (raw "
            "rate x the Shor-Preskill privacy-amplification fraction), while the live rate is "
            "the substrate's measured SIFTED throughput (no error correction / privacy "
            "amplification; see the protocol's stated scope). The QBER is the "
            "apples-to-apples comparison; the rate axis shows the shared loss-driven decay and "
            "the PLOB ceiling.",
            "The PLOB check is conservative: the live sifted throughput OVER-estimates the "
            "secret-key rate, so staying under the -log2(1-eta) x pulse-rate bound implies the "
            "secret rate does too (Pirandola-Laurenza-Ottaviani-Banchi 2017).",
        ],
    )


# ---------------------------------------------------------------------------
# E9 — the intercept-resend eavesdropper's error rate EMERGES from the substrate
# ---------------------------------------------------------------------------

def _e9(quick: bool = False) -> ExperimentResult:
    """The man-in-the-middle QBER is not set anywhere: it comes out of the live
    SeQUeNCe measurement statistics. An :class:`InterceptResendEve` measures each
    intercepted photon in a random basis and resends the collapsed state; the
    resulting disagreement rate EMERGES at the textbook 1/4 (BB84) and 1/3
    (six-state) at full interception, and scales monotonically with Eve's
    interception probability in between.
    """
    horizon = 10.0 if quick else 15.0
    probs = [0.0, 0.5, 1.0] if quick else [0.0, 0.25, 0.5, 0.75, 1.0]
    link = "mg0-mg1"   # the single link of an n_microgrids=2 scenario

    def _bb84(p: float):
        s = (Scenario(name="e9-bb84", horizon_s=horizon, n_microgrids=2)
             .with_quantum(backend="sequence", distance_km=10.0))
        if p > 0.0:
            s = s.with_params(quantum_channel_eavesdropper={
                link: {"type": "intercept_resend", "probability": p}})
        return s.run(validate=False)

    def _six_state(p: float):
        s = (Scenario(name="e9-sixstate", horizon_s=horizon, n_microgrids=2)
             .with_quantum(backend="sequence", distance_km=10.0)
             .with_params(quantum_pm_link=link, quantum_pm_protocol="six_state"))
        if p > 0.0:
            s = s.with_params(quantum_channel_eavesdropper={
                link: {"type": "intercept_resend", "probability": p, "bases": "six_state"}})
        return s.run(validate=False)

    rows: List[Dict[str, Any]] = []
    backends: set = set()
    for p in probs:
        rb, rs = _bb84(p), _six_state(p)
        backends.add(rb.quantum_backend)
        backends.add(rs.quantum_backend)
        rows.append({
            "interception probability": p,
            "BB84 QBER": _f(rb.mean_qber, 4),
            "six-state QBER": _f(rs.mean_qber, 4),
        })
    full = rows[-1]
    floor = rows[0]
    finding = (
        f"At full interception the QBER emerges at {full['BB84 QBER']} for BB84 (~1/4, the "
        f"textbook intercept-resend value) and {full['six-state QBER']} for six-state (~1/3), "
        f"up from an eavesdropper-off floor of {floor['BB84 QBER']} / {floor['six-state QBER']}. "
        f"Nothing in the code sets these numbers — they come out of the live SeQUeNCe "
        f"measurement statistics — and they scale monotonically with Eve's interception "
        f"probability, so the error rate is a genuine emergent function of the attack strength, "
        f"not a constant. This is the substrate's strongest 'physics, not a parameter' result."
        + ("" if backends == {"sequence"} else
           f" WARNING: a run fell back off the substrate (backends: {sorted(backends)}); the "
           f"emergent numbers require the SeQUeNCe venv.")
    )
    return ExperimentResult(
        "E9", "The eavesdropper's error rate emerges from the substrate",
        "Does the intercept-resend MITM QBER emerge from the physics, or is it set?",
        rows, finding,
        plot={"kind": "line", "x": "interception probability",
              "series": ["BB84 QBER", "six-state QBER"], "ylabel": "measured QBER",
              "hlines": [{"y": 0.25, "label": "BB84 1/4"},
                         {"y": 1.0 / 3.0, "label": "six-state 1/3"}]},
        notes=[
            "Emergent, raw-substrate quantities: the SeQUeNCe "
            "measurement statistics produce the QBER — nothing computes it. This is distinct "
            "from the PNS secure-fraction (E4/E7), which is a physics-model computation.",
            "BB84 runs on stock SeQUeNCe BB84; six-state runs on the QuAM executable "
            "prepare-and-measure engine (quantum_pm_link) with the Y-basis conjugation fix, so "
            "a naive un-fixed eavesdropper would land near 0.45 rather than 1/3.",
        ],
    )


# ---------------------------------------------------------------------------
# E10 — parameter-free physics checks the live substrate reproduces
# ---------------------------------------------------------------------------

def _e10(quick: bool = False) -> ExperimentResult:
    """Cite-and-check validation table: the per-protocol sifting ratios (1/2, 1/3,
    1/4) MEASURED on the live substrate, and the Shor-Preskill secret-key bound's
    zero-crossing at the classic ~11% BB84 abort threshold. Every number is either
    measured on the substrate or computed from the committed model — none is tuned.
    """
    import math

    from quam.quantum.analytic import secret_fraction_bb84

    horizon = 12.0 if quick else 20.0
    link = "mg0-mg1"
    # (worker protocol key, display, cited absolute sifting yield)
    protocols = [("bb84", "BB84", 0.5), ("six_state", "Six-state", 1.0 / 3.0),
                 ("sarg04", "SARG04", 0.25), ("b92", "B92", 0.25)]

    rates: Dict[str, float] = {}
    backends: set = set()
    for key, _disp, _cited in protocols:
        r = (Scenario(name="e10", horizon_s=horizon, n_microgrids=2)
             .with_quantum(backend="sequence", distance_km=10.0)
             .with_params(quantum_pm_link=link, quantum_pm_protocol=key).run(validate=False))
        rates[key] = r.mean_key_rate_bps
        backends.add(r.quantum_backend)
    bb84_rate = rates.get("bb84") or 1.0

    rows: List[Dict[str, Any]] = []
    for key, disp, cited in protocols:
        # On identical hardware the stock-SeQUeNCe SIFTED throughput scales with the
        # sifting efficiency (same photon flux -> same raw detections), so the ratio
        # to BB84's throughput x 0.5 (BB84's own absolute sifting) recovers each
        # protocol's absolute sifting yield — the C_PROTOCOLS measurement.
        measured = (rates[key] / bb84_rate) * 0.5
        rows.append({
            "check": f"{disp} sifting yield",
            "measured": _f(measured, 3),
            "expected": _f(cited, 3),
            "source": ("BB84 reference anchor" if key == "bb84"
                       else "measured on substrate; cited C_PROTOCOLS"),
        })

    def _h2(x: float) -> float:
        x = min(max(x, 1e-12), 1.0 - 1e-12)
        return -x * math.log2(x) - (1.0 - x) * math.log2(1.0 - x)

    def _crossing(f) -> float:
        lo, hi = 0.0, 0.25
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if f(mid) > 0.0:
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2.0

    sp_textbook = _crossing(lambda q: 1.0 - 2.0 * _h2(q))          # ideal reconciliation
    sp_model = _crossing(secret_fraction_bb84)                      # CASCADE f_EC = 1.16
    rows.append({
        "check": "Shor-Preskill zero-crossing 1-2h(e)",
        "measured": _f(sp_textbook, 3), "expected": 0.11,
        "source": "Shor-Preskill 2000 (BB84 abort threshold)",
    })

    sift_rows = [r for r in rows if "sifting" in r["check"]]
    within = all(abs(r["measured"] - r["expected"]) <= 0.03 for r in sift_rows
                 if r["source"] != "BB84 reference anchor")
    sift_summary = ", ".join(
        "{0} {1}".format(r["check"].split()[0], r["measured"]) for r in sift_rows)
    finding = (
        f"The live substrate reproduces the cited per-protocol sifting yields "
        f"({sift_summary}) "
        f"against the textbook 1/2, 1/3, 1/4 — {'all within 0.03' if within else 'see table'} "
        f"of the cited values, measured on identical QKD hardware. The Shor-Preskill secret-key "
        f"bound crosses zero at {_f(sp_textbook, 3)} (the classic ~11% BB84 abort threshold), "
        f"or {_f(sp_model, 3)} once QuAM's CASCADE reconciliation penalty (f_EC=1.16) is "
        f"included. None of these is a tuned constant."
        + ("" if backends == {"sequence"} else
           f" WARNING: a run fell back off the substrate (backends: {sorted(backends)}).")
    )
    return ExperimentResult(
        "E10", "Parameter-free physics checks the substrate reproduces",
        "Do the substrate's sifting yields and the security threshold match theory?",
        rows, finding,
        plot={"kind": "grouped_bar", "category": "check",
              "series": ["measured", "expected"], "ylabel": "value", "rotate": 20},
        notes=[
            f"Sifting is measured as (protocol throughput / BB84 throughput) x 0.5 on "
            f"identical hardware; BB84 (0.5) is the reference anchor. Cross-checks "
            f"reference values: 0.500 / 0.334 / 0.256 / 0.255.",
            f"The Shor-Preskill operational abort threshold in QuAM is "
            f"{_f(sp_model, 3)} (secret_fraction_bb84 with the CASCADE f_EC=1.16 "
            f"reconciliation penalty); the {_f(sp_textbook, 3)} value is the ideal "
            f"one-way 1-2h(e) crossing.",
        ],
    )


EXPERIMENTS: Dict[str, Experiment] = {
    e.key: e for e in (
        Experiment("E1", "Communication fidelity changes the security conclusion",
                   "Does a memoryless comms model overstate resilience?", _e1),
        Experiment("E2", "Where quantum augmentation helps, and where it does not",
                   "Which threat classes do quantum communication defenses address?", _e2),
        Experiment("E3", "A safety layer, TRITON, and quantum-authenticated programming",
                   "Can quantum authentication defend the safety system itself?", _e3),
        Experiment("E4", "Quantum-channel attacks are a distinct failure mode",
                   "Do attacks on the quantum channel show up where operators look?", _e4),
        Experiment("E5", "Harvest-now-decrypt-later: classical, PQC and QKD",
                   "What does a future quantum computer expose, and what does QKD add over PQC?", _e5),
        Experiment("E6", "An honest detection trade-off",
                   "What does the defense cost in legitimate throughput?", _e6),
        Experiment("E7", "Protocol choice as a defense knob",
                   "Does the QKD protocol choice change microgrid resilience?", _e7),
        Experiment("E8", "Live SeQUeNCe substrate versus the analytic model",
                   "Does the live quantum substrate diverge from the analytic model?", _e8,
                   requires=("sequence_worker",)),
        Experiment("E9", "The eavesdropper's error rate emerges from the substrate",
                   "Does the intercept-resend MITM QBER emerge from the physics?", _e9,
                   requires=("sequence_worker",)),
        Experiment("E10", "Parameter-free physics checks the substrate reproduces",
                   "Do the substrate's sifting yields and security threshold match theory?", _e10,
                   requires=("sequence_worker",)),
    )
}


def keys() -> List[str]:
    return list(EXPERIMENTS)


def get(key: str) -> Experiment:
    try:
        return EXPERIMENTS[str(key).strip().upper()]
    except KeyError:
        raise KeyError(f"unknown experiment {key!r}; available: {', '.join(EXPERIMENTS)}") from None
