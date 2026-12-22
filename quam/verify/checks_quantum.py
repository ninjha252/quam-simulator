"""Quantum and hybrid checks with explicit limits on external validation."""
from __future__ import annotations

import math
import os
import random
import json
from functools import lru_cache
from pathlib import Path
from time import perf_counter


def _row(id, module, feature, method, reference, citation, expected, tolerance,
         measured, verdict, notes, runtime):
    return dict(id=id, module=module, feature=feature, method=method,
                reference=reference, citation=citation, expected=expected,
                tolerance=tolerance, measured=measured, verdict=verdict,
                seed=2027, runtime_s=round(runtime, 6), notes=notes)


def qkd(quick=False):
    from quam.core.config import ScenarioConfig
    from quam.core.interfaces import SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.provider import AnalyticQuantumLinkProvider
    from quam.quantum.sequence_provider import SequenceQuantumLinkProvider, _venv_python_path
    start = perf_counter()
    if not Path(_venv_python_path()).exists():
        return _row("V-Q1", "quantum", "QKD rate and QBER vs distance",
                    "Matched analytic and SeQUeNCe provider sweep", "SeQUeNCe BB84",
                    "Wu et al., Quantum Science and Technology 6, 045027 (2021), DOI:10.1088/2058-9565/ac22f6",
                    None, "cross-backend curve; published link within factor 2", None, "SKIPPED",
                    "SeQUeNCe worker venv absent; analytic substitution prohibited.", perf_counter()-start)
    sweep = []
    try:
        for km in ([10, 50] if quick else [10, 30, 50, 80]):
            cfg = ScenarioConfig(name="qkd_sweep", seed=2027, horizon_s=4 if quick else 8,
                                 step_s=1, n_microgrids=2,
                                 params={"quantum_link_distance_km": km})
            measures = {}
            for cls, label in ((AnalyticQuantumLinkProvider, "analytic"),
                               (SequenceQuantumLinkProvider, "sequence")):
                p = cls()
                p.setup(cfg, derive_rng(cfg.seed, p.name))
                try:
                    if label == "sequence" and p.backend != "sequence":
                        raise RuntimeError(f"worker fell back: {p.describe()}")
                    w = WorldState(clock=SimClock(step_s=1))
                    rates, qbers = [], []
                    for t in range(int(cfg.horizon_s)):
                        w.clock.t_s = t
                        p.step(w)
                        rates.append(w.quantum.link_key_rate_bps["mg0-mg1"])
                        qbers.append(w.quantum.link_qber["mg0-mg1"])
                    measures[label] = dict(mean_rate_bps=sum(rates)/len(rates),
                                           mean_qber=sum(qbers)/len(qbers), backend=getattr(p, "backend", label))
                finally:
                    p.teardown()
            sweep.append(dict(distance_km=km, **measures))
        return _row("V-Q1", "quantum", "QKD rate and QBER vs distance",
                    "Matched provider sweep over fiber distance", "SeQUeNCe and a published parameterized link",
                    "Wu et al., QST 6 045027 (2021), DOI:10.1088/2058-9565/ac22f6; "
                    "USTC candidate arXiv:2307.02364, full link parameters unavailable offline.",
                    "reference UNVERIFIED", "published rate within factor 2", sweep,
                    "reference UNVERIFIED", "The backend comparison is measured. USTC detector efficiency, dark "
                    "count, repetition rate, loss and secret rate were not confirmed from the paper, "
                    "so the required hardware reproduction cannot be claimed.", perf_counter()-start)
    except Exception as exc:
        return _row("V-Q1", "quantum", "QKD rate and QBER vs distance", "Provider sweep",
                    "SeQUeNCe BB84", "Wu et al., QST 6 045027 (2021), DOI:10.1088/2058-9565/ac22f6",
                    None, None, sweep, "FAIL", repr(exc), perf_counter()-start)


def finite_key(quick=False):
    from quam.quantum.finite_key import qber_upper_bound, finite_key_length
    from scipy.stats import hypergeom
    start = perf_counter()
    values = []
    for total in ([1000, 10000] if quick else [1000, 3000, 10000, 30000, 100000]):
        m, n = total//10, total-total//10
        eps_pe = eps_cor = eps_pa = 1e-10
        errors = round(.01*m)
        qobs = errors/m
        # Serfling (1974) bounds population minus sample. Convert to the
        # retained subset with Q_pop-Q_sample=(n/N)(Q_retained-Q_sample).
        population_delta = math.sqrt((1-(m-1)/total)*math.log(1/eps_pe)/(2*m))
        qub = min(1.0, qobs + total/n * population_delta)
        def h(x):
            return 0.0 if x in (0, 1) else -x*math.log2(x)-(1-x)*math.log2(1-x)
        independent = (0.0 if qub >= .5 else max(0.0, n*(1-h(qub)) - n*1.16*h(qobs)
                       - math.log2(2/eps_cor) - 2*math.log2(1/(2*eps_pa))))
        model_qub = qber_upper_bound(errors, m, n, eps_pe)
        model_len, _ = finite_key_length(n, model_qub, qobs, 1.16, eps_cor, eps_pa)
        values.append(dict(block_bits=total, sample_bits=m, observed_errors=errors,
                           epsilon_parameter_estimation=eps_pe, epsilon_correctness=eps_cor,
                           epsilon_privacy_amplification=eps_pa,
                           population_deviation=population_delta,
                           retained_conversion=total/n,
                           independent_upper_qber=qub, model_upper_qber=model_qub,
                           independent_key_bits=independent, model_key_bits=model_len,
                           relative_difference=abs(independent-model_len)/max(independent, 1)))
    coverage = []
    for total, m, eps in ([(200, 100, .05)] if quick else
                          [(100, 10, .05), (100, 50, .05), (200, 20, .05),
                           (200, 100, .05), (200, 140, .05), (200, 100, .001)]):
        n = total - m
        worst = (0.0, None)
        counterexample = None
        for population_errors in range(total + 1):
            violation = 0.0
            for sample_errors in range(max(0, m-(total-population_errors)), min(m, population_errors)+1):
                retained_qber = (population_errors-sample_errors)/n
                # Include the entire error-rate range: the confidence bound
                # itself must cover rates above the no-key threshold too.
                if retained_qber > qber_upper_bound(sample_errors, m, n, eps) + 1e-12:
                    violation += float(hypergeom.pmf(sample_errors, total, population_errors, m))
            if violation > worst[0]:
                worst = (violation, population_errors)
            if (total, m, population_errors) == (200, 100, 60):
                counterexample = violation
        coverage.append(dict(block_bits=total, sample_bits=m, epsilon=eps,
                             worst_population_errors=worst[1], worst_violation_probability=worst[0],
                             counterexample_k60=counterexample))
    ok = all(x["relative_difference"] <= .01 and
             abs(x["independent_upper_qber"]-x["model_upper_qber"]) < 1e-12 for x in values)
    ok &= all(x["worst_violation_probability"] <= x["epsilon"] + 1e-12 for x in coverage)
    return _row("V-Q2", "quantum", "Finite-key retained-bit bound", "Serfling population-to-retained transcription, "
                "security-budget accounting and exact hypergeometric coverage",
                "Serfling without-replacement QBER upper bound plus composable privacy amplification",
                "Serfling, Annals of Statistics 2(1), 1974, DOI:10.1214/aos/1176342611; "
                "Tomamichel et al., Nature Communications 3, 634 (2012), DOI:10.1038/ncomms1631.",
                "retained bound covers with probability at least 1-epsilon",
                "1% key-length difference; exact violation probability <= epsilon",
                dict(block_sweep=values, exact_coverage=coverage),
                "reference UNVERIFIED" if ok else "FAIL", "Serfling population deviation is multiplied by N/n "
                "for retained bits. Exact hypergeometric enumeration tests coverage without a Monte Carlo CI. "
                "The simplified key-accounting formula's equivalence to Tomamichel's full security proof "
                "remains unverified.", perf_counter()-start)


def qsdc(quick=False):
    from quam.hybrid.modes import QSDCChannel
    start = perf_counter()
    channel = QSDCChannel(saturation="flat")
    c3_path = Path(__file__).resolve().parents[2] / "results/c3/r2/tables.json"
    if not c3_path.exists():
        return _row("V-Q3", "quantum", "M5 QSDC rate vs distance", "C3 artifact",
                    "Zhang et al. 2022", "DOI:10.1038/s41377-022-00769-w", None,
                    "1% at calibration anchors", None, "SKIPPED", "C3 calibration artifact absent.",
                    perf_counter()-start)
    c3_data = json.loads(c3_path.read_text())["m5_times"]
    c3_rates = {int(x["distance_km"]): float(x["rate_bps"]) for x in c3_data
                if x.get("saturation") == "flat"}
    points = [(30.0, 22400.0), (100.0, .54)]
    data = [dict(distance_km=d, published_rate_bps=rate,
                 c3_rate_bps=c3_rates.get(int(d)), model_rate_bps=channel.rate(d),
                 relative_error=abs(channel.rate(d)-rate)/rate)
            for d, rate in points]
    curve = [dict(distance_km=d, rate_bps=channel.rate(d)) for d in range(0, 101, 5)]
    return _row("V-Q3", "quantum", "M5 QSDC calibration reproduction", "Read calibrated M5 channel and C3 anchors",
                "Zhang et al. 2022: 22.4 kbit/s near 30 km, 0.54 bit/s at 100 km",
                "Zhang et al., Light: Science & Applications 11, 83 (2022), reported link rates, "
                "DOI:10.1038/s41377-022-00769-w; values confirmed in project review; "
                "C3 output results/c3/r2/tables.json m5_times.",
                points, "1% at calibration anchors", dict(points=data, curve=curve),
                "PASS" if all(x["relative_error"] <= .01 and x["c3_rate_bps"] is not None
                              and abs(x["c3_rate_bps"]-x["model_rate_bps"]) < 1e-9 for x in data) else "FAIL",
                "These are the same two points used to calibrate C3, so agreement is a "
                "calibration reproduction; independent predictive validation remains outstanding. "
                "Paper uses different fiber conditions at the two distances. The 1% threshold "
                "checks representation/rounding of the supplied anchors, not model prediction.", perf_counter()-start)


@lru_cache(maxsize=2)
def qds(quick=False):
    from quam.proto.quantum.qds import QDSVerifier
    from quam.comms.messages import Message, MsgType
    start = perf_counter()
    rng = random.Random(2027)
    v = QDSVerifier(n_microgrids=3)
    v.setup_keys(random.Random(2027))
    for link in ("mg0-mg1", "mg1-mg2"):
        v.pools.refill_from_rate(link, 100000, 1)
    doc = b"verify forged command"
    valid = v.sign("mg1", "mg0", doc)
    if not valid:
        return _row("V-PR1", "primitives", "QDS forgery", "Verifier Monte Carlo",
                    "OTUH-QDS bound", "arXiv:2301.01132 section IV.2.2", None, None, None,
                    "FAIL", "Could not provision valid QDS signing fixture.", perf_counter()-start)
    def msg(bundle):
        return Message(msg_id=1, created_ms=0, src="mg1", dst="mg0", msg_type=MsgType.CONTROL_SETPOINT,
                       priority=60, deadline_ms=1000, size_bytes=64,
                       payload={"qds_sig": bundle})
    valid_ok = v.verify(msg(valid), doc)
    n = 300 if quick else 2000
    accepted = 0
    downgrade_accepted = 0
    for _ in range(n):
        forged = dict(valid)
        forged["sig"] = rng.randbytes(32).hex()
        accepted += bool(v.verify(msg(forged), doc))
        # An attacker controls the serialized bundle, including n_bits. The
        # verifier must bind it to its configured 128-bit security parameter.
        downgraded = dict(valid)
        downgraded["n_bits"] = 1
        downgraded["sig"] = rng.randbytes(1).hex()
        downgraded["p_masked"] = rng.randbytes(1).hex()
        downgrade_accepted += bool(v.verify(msg(downgraded), doc))
    # Exact two-sided Clopper-Pearson 95% interval.
    from scipy.stats import beta
    lo = 0.0 if accepted == 0 else float(beta.ppf(.025, accepted, n-accepted+1))
    hi = 1.0 if accepted == n else float(beta.ppf(.975, accepted+1, n-accepted))
    downgrade_lo = 0.0 if downgrade_accepted == 0 else float(beta.ppf(.025, downgrade_accepted, n-downgrade_accepted+1))
    downgrade_hi = 1.0 if downgrade_accepted == n else float(beta.ppf(.975, downgrade_accepted+1, n-downgrade_accepted))
    bound = 1e-19
    measured = dict(valid_accepted=valid_ok, attempts=n, forged_accepted=accepted,
                    acceptance_rate=accepted/n, ci95=[lo, hi], cited_bound=bound,
                    downgraded_n_bits=1, downgrade_forged_accepted=downgrade_accepted,
                    downgrade_acceptance_rate=downgrade_accepted/n,
                    downgrade_ci95=[downgrade_lo, downgrade_hi])
    return _row("V-PR1", "primitives", "QDS random forgery acceptance", "Random canonical-width signature replacement against QDSVerifier",
                "OTUH-QDS 384-bit signing example security bound about 1e-19",
                "National Science Review 10, nwac228 (2023), DOI:10.1093/nsr/nwac228; "
                "LFSR bound m*2^(1-H_n), arXiv:2301.01132 section IV.2.2.",
                dict(published_bound_for_384_bit_example=bound),
                "report 95% CI and 0/n upper limit; theoretical bound is not empirically testable here", measured,
                "FAIL" if not valid_ok or accepted else "reference UNVERIFIED",
                f"Zero successes in {n:,} trials only bounds the empirical rate by the reported "
                f"95% upper limit ({hi:.6g}). The cited 1e-19 is a theoretical 384-bit example, "
                "not a measured property of this 128-bit verifier; residual min-entropy is unknown.",
                perf_counter()-start)


def qds_downgrade(quick=False):
    start = perf_counter()
    result = qds(quick)
    x = result["measured"]
    if not x:
        return _row("V-PR1D", "primitives", "QDS width downgrade", "One-bit forged bundle",
                    "Verifier-owned width", "quam/proto/quantum/qds.py", 0, "zero accepted",
                    None, "FAIL", "QDS fixture unavailable.", perf_counter()-start)
    accepted = x["downgrade_forged_accepted"]
    return _row("V-PR1D", "primitives", "QDS width downgrade", "One-bit forged bundle",
                "Verifier-owned 128-bit width", "quam/proto/quantum/qds.py; M-1 fix",
                0, "zero accepted", dict(attempts=x["attempts"], accepted=accepted,
                                       ci95=x["downgrade_ci95"]),
                "PASS" if accepted == 0 else "FAIL",
                "The bundle's n_bits must not reduce the verifier's configured security width.",
                perf_counter()-start)


def qds_malformed(quick=False):
    from quam.proto.quantum.qds import QDSVerifier
    from quam.comms.messages import Message, MsgType
    start = perf_counter()
    v = QDSVerifier(n_microgrids=3)
    v.setup_keys(random.Random(2027))
    for link in ("mg0-mg1", "mg1-mg2"):
        v.pools.refill_from_rate(link, 100000, 1)
    doc = b"verify malformed signature"
    valid = v.sign("mg1", "mg0", doc)
    if valid is None:
        return _row("V-PR1M", "primitives", "QDS malformed bundle", "Canonical field checks",
                    "Verifier-owned lengths", "quam/proto/quantum/qds.py", None, "all reject",
                    None, "FAIL", "Could not provision valid signature.", perf_counter()-start)
    def verify(bundle):
        msg = Message(msg_id=1, created_ms=0, src="mg1", dst="mg0",
                      msg_type=MsgType.CONTROL_SETPOINT, priority=60,
                      deadline_ms=1000, size_bytes=64, payload={"qds_sig": bundle})
        return v.verify(msg, doc)
    cases = {"short_sig": dict(valid, sig=valid["sig"][:-2]),
             "long_sig": dict(valid, sig=valid["sig"] + "00"),
             "short_mask": dict(valid, p_masked=valid["p_masked"][:-2]),
             "short_doc": dict(valid, doc=valid["doc"][:-2]),
             "nonhex_sig": dict(valid, sig="zz" + valid["sig"][2:]),
             "missing_mask": {k: val for k, val in valid.items() if k != "p_masked"},
             "wrong_width": dict(valid, n_bits=1)}
    rejected = {name: not verify(bundle) for name, bundle in cases.items()}
    honest = verify(valid)
    return _row("V-PR1M", "primitives", "QDS malformed bundle", "Canonical field lengths, encoding and width",
                "Verifier-owned canonical bundle", "quam/proto/quantum/qds.py; M-1 fix",
                "valid signature accepted; every malformed case rejected", "exact",
                dict(valid_accepted=honest, rejected=rejected),
                "PASS" if honest and all(rejected.values()) else "FAIL",
                "Separate malformed-input check; each case is independently evaluated.", perf_counter()-start)


def kem(quick=False):
    from quam.hybrid.modes import DEFAULTS, LinkState, ModeSealer, Mode, Level, resolve
    start = perf_counter()
    state = LinkState.analytic(rtt_s=DEFAULTS["rtt_s"])
    resolve([b"verify ML-KEM overhead"], [Level.L3], [Mode.M2], state, "S")
    ModeSealer(state).seal(Mode.M2, b"verify ML-KEM overhead", b"quam-b2")
    ledger = state.ledger.to_dict()["per_mode"]["M2"]
    bytes_model = ledger.get("m2_key_share_bytes", 0)
    latency = ledger.get("added_latency_s", 0)
    valid_fips = bytes_model == 1184+1088
    return _row("V-H2", "hybrid", "ML-KEM M2 byte accounting", "Read M2 ledger defaults",
                "FIPS 203 ML-KEM-768 public key and ciphertext sizes",
                "NIST FIPS 203, Table 3 (ML-KEM-768 ek 1184 B, ct 1088 B), DOI:10.6028/NIST.FIPS.203; "
                "one extra RTT is a QuAM simulator assumption, not a FIPS value.",
                dict(ek_bytes=1184, ct_bytes=1088, total_bytes=2272),
                "exact FIPS byte sizes", dict(m2_bytes=bytes_model,
                extra_rtts=latency/DEFAULTS["rtt_s"], default_rtt_s=DEFAULTS["rtt_s"],
                added_latency_s=latency),
                "PASS" if valid_fips else "FAIL", "FIPS size arithmetic is confirmed. The added one RTT "
                "is a simulator assumption; published PQ-TLS tests do not support a universal extra RTT "
                "(arXiv:2605.17955; arXiv:2607.29005). No ML-KEM handshake was executed here.",
                perf_counter()-start)


def kem_latency(quick=False):
    start = perf_counter()
    x = kem(quick)["measured"]
    return _row("V-H2L", "hybrid", "M2 latency assumption", "Read configured added latency",
                "Published PQ-TLS connection-time measurements",
                "arXiv:2605.17955 reports ML-KEM-512 connection time 24.7 to 30.4 ms; "
                "arXiv:2607.29005 reports median ML-KEM-768 latency delta 0 ms.",
                "No universal extra RTT is established", "descriptive only", x,
                "reference UNVERIFIED", "QuAM's extra one RTT is an explicit simulator assumption. "
                "These two testbeds do not validate it as a general measurement.", perf_counter()-start)


def run(quick=False):
    return [qkd(quick), finite_key(quick), qsdc(quick), qds(quick), qds_downgrade(quick),
            qds_malformed(quick), kem(quick), kem_latency(quick)]
