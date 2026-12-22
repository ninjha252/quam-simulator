"""QKD-vs-PQC comparison — the deliverable (table + curves).

Mirrors ``quam.analysis.reproduce``: pure reuse of the simulator's own observables +
the cited cost model (``quam.crypto.pqc_math``), touches no provider, cannot perturb
the regression. Emits ONE honest scorecard **table** + three **curves**:

* **Curve 1 — HNDL exposure divergence** (the headline): recoverable secret bits vs
  sim time. Today's classical X25519 link steps up at the CRQC epoch (retroactive).
  ML-KEM stays at 0 through the CRQC epoch and steps up only in the opt-in what-if
  where its own hardness assumption later fails. QKD stays flat 0 throughout.
* **Curve 2 — DoS-robustness contrast** (the honest counter-point): established rate
  vs a QBER ramp. QKD's ``secret_fraction_bb84`` collapses to 0 near QBER≈0.11
  (eavesdropping-detected abort); PQC's rate is unaffected.
* **Curve 3 — cost vs parameter set**: bandwidth + latency across {512/44, 768/65,
  1024/87}, straight from the cited constants.

**Honest framing (do NOT dress it up):** against today's classical baseline, BOTH
PQC and QKD close the CRQC hole. Against PQC, QKD wins exactly ONE row: its secrecy
rests on no computational assumption, so it survives an unforeseen break of the PQC
mathematics. That is a hedge, not a certainty. PQC wins the rest (cost, latency,
bandwidth, authentication-from-nothing, DoS-robustness, commodity hardware). That
quantified tradeoff IS the main result. (An earlier version of this table
said QKD wins "forward secrecy vs CRQC" against PQC, which assumed a CRQC breaks
ML-KEM. It does not.) Qualitative rows cite NSA/NCSC (secondary for
NSA; verify against the primary before the
quote is reused).

Run:  python3 -m quam.analysis.pqc_compare
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from quam.crypto import pqc_math as pm
from quam.quantum.analytic import secret_fraction_bb84
from quam.quantum.primitives.qds_math import QDS_SIGNATURE_KEY_BITS


def build_comparison_table(kem: str = pm.DEFAULT_KEM, sig: str = pm.DEFAULT_SIG) -> Dict[str, Any]:
    """The classical / PQC / QKD scorecard as a structured dict.

    Every PQC number is a cited ``pqc_math`` figure; the QKD numbers are the
    simulator's own model (``secret_fraction_bb84`` / the QDS signature width). The
    ``classical`` column is the pre-migration X25519 baseline and is filled only on the
    security rows (its cost rows are not modeled). The decisive rows are
    ``forward_secure_vs_crqc`` (classical loses, PQC and QKD hold),
    ``no_hardness_assumption`` (only QKD) and ``robust_vs_qkd_dos`` (QKD loses).
    """
    kem_hs_latency_us = pm.kem_handshake_latency_s(kem) * 1e6
    return {
        "kem_paramset": kem,
        "sig_paramset": sig,
        "rows": {
            "key_estab_op_latency_us": {
                "qkd": 0.0,  # continuous distillation; no per-op handshake latency
                "pqc": round(kem_hs_latency_us, 2),
                "note": "PQC = keygen+encaps+decaps [CITED cycles / PROJECT-OWN clock]",
            },
            "auth_sign_latency_us": {
                "qkd": None,  # QDS Toeplitz-hash (cheap; not the modeled axis)
                "pqc": round(pm.sig_op_latency_s("sign", sig) * 1e6, 2),
                "note": "PQC = ML-DSA sign [CITED C3b]",
            },
            "auth_verify_latency_us": {
                "qkd": None,
                "pqc": round(pm.sig_op_latency_s("verify", sig) * 1e6, 2),
                "note": "PQC = ML-DSA verify [CITED C3b]",
            },
            "handshake_wire_bytes": {
                "qkd": 0,  # no key-bearing ciphertext on the wire (info-theoretic)
                "pqc": pm.kem_handshake_wire_bytes(kem),  # ek+ct [CITED C1]
            },
            "signature_bytes": {
                "qkd": QDS_SIGNATURE_KEY_BITS // 8,   # QDS 384-bit signature = 48 B [CITED qds_math]
                "pqc": pm.sig_message_overhead_bytes(sig),  # ML-DSA sig [CITED C2]
            },
            "forward_secure_vs_crqc": {
                "classical": pm.broken_by_crqc("X25519") is False,   # False: Shor
                "qkd": pm.broken_by_crqc("qkd") is False,            # True
                "pqc": pm.broken_by_crqc(kem) is False,              # True (FIPS 203)
                "note": "recorded traffic survives a CRQC? Shor breaks ECDHE/RSA; no known "
                        "quantum algorithm breaks Module-LWE. The row classical loses.",
            },
            "no_hardness_assumption": {
                "classical": False,
                "qkd": not pm.confidentiality_is_computational("qkd"),  # True
                "pqc": not pm.confidentiality_is_computational(kem),    # False
                "note": "survives an UNFORESEEN break of the maths (precedent: SIKE 2022). "
                        "The one row QKD wins over PQC; a hedge, not a certainty.",
            },
            "robust_vs_qkd_dos": {
                "classical": True,  # no quantum channel to starve
                "qkd": False,  # QBER flood -> secret_fraction_bb84 -> 0 (fail-closed)
                "pqc": True,   # classical channel, unaffected by QBER
                "note": "the honest counter-point — PQC survives the DoS that starves QKD",
            },
            "hardware": {
                "qkd": "special optics, point-to-point, trusted relays [CITED C6a NSA]",
                "pqc": "commodity CPU, any network topology [CITED C6b NCSC]",
            },
            "authentication_from_nothing": {
                "qkd": False,  # needs pre-shared/PQC bootstrap [CITED C6b NCSC]
                "pqc": True,   # ML-DSA is a signature
            },
        },
        # The honest one-line verdict.
        "verdict": ("Against today's classical key exchange, PQC and QKD both survive a "
                    "CRQC. Over PQC, QKD wins exactly one row (no hardness assumption, so "
                    "it survives an unforeseen break of the PQC maths); PQC wins cost, "
                    "latency, bandwidth, authentication, DoS-robustness, and "
                    "commodity-hardware deployability."),
    }


def dos_robustness_curve(
    qber_values: Tuple[float, ...] = (0.0, 0.02, 0.05, 0.08, 0.10, 0.11, 0.12, 0.15),
    qkd_base_rate_bps: float = 1e6,
    kem: str = pm.DEFAULT_KEM,
) -> List[Dict[str, float]]:
    """Curve 2: established secret rate vs QBER. QKD collapses at abort; PQC is flat.

    QKD rate = ``qkd_base_rate_bps * secret_fraction_bb84(qber)`` (the project's own
    Shor-Preskill model, already cited in ``analytic.py``); PQC rate = constant
    ``pqc_established_bps`` (QBER-independent — classical channel).

    **The message of this curve is the SHAPE, not the magnitude**:
    QKD's rate *collapses* to 0 under a QBER flood; PQC's is *flat*. Both absolute
    anchors are illustrative, NOT the comparison's point:
    * ``qkd_base_rate_bps`` (default 1e6) is a [PROJECT-OWN] illustrative metro-QKD
      anchor — the real value is distance/hardware-dependent (``QKDLinkParameters``).
    * PQC's plotted rate is handshake-PERIOD-limited (``PQC_SHARED_SECRET_BITS /
      PQC_HANDSHAKE_PERIOD_S`` = 256 bps at the 1 s default), FAR below its
      compute-bound ceiling (see ``pqc_compute_ceiling_bps`` in each row, ≈ Mbps).
    Do NOT read the raw magnitudes as "QKD establishes N× more key" — that is the
    period/anchor artifact the scorecard table deliberately omits.
    """
    pqc_rate = pm.pqc_established_bps(kem)
    # The compute-bound ceiling (period → 0): shared_secret_bits / handshake_latency.
    pqc_ceiling = pm.shared_secret_bits(kem) / pm.kem_handshake_latency_s(kem)
    out: List[Dict[str, float]] = []
    for q in qber_values:
        out.append({
            "qber": float(q),
            "qkd_rate_bps": qkd_base_rate_bps * secret_fraction_bb84(float(q)),
            "pqc_rate_bps": pqc_rate,
            "pqc_compute_ceiling_bps": pqc_ceiling,
        })
    return out


def cost_vs_paramset() -> List[Dict[str, Any]]:
    """Curve 3: handshake bandwidth + total op latency across the three category tiers."""
    out: List[Dict[str, Any]] = []
    for kem, sig in (("ML-KEM-512", "ML-DSA-44"),
                     ("ML-KEM-768", "ML-DSA-65"),
                     ("ML-KEM-1024", "ML-DSA-87")):
        out.append({
            "kem": kem,
            "sig": sig,
            "category": pm.ML_KEM_CATEGORY[kem],
            "handshake_wire_bytes": pm.kem_handshake_wire_bytes(kem),
            "harvestable_ct_bytes": pm.kem_harvestable_ciphertext_bytes(kem),
            "signature_bytes": pm.sig_message_overhead_bytes(sig),
            "kem_handshake_latency_us": round(pm.kem_handshake_latency_s(kem) * 1e6, 2),
            "sig_sign_latency_us": round(pm.sig_op_latency_s("sign", sig) * 1e6, 2),
        })
    return out


def _hndl_trace(horizon_s: float, n_microgrids: int, pqc_cfg: Any,
                hndl_cfg: Dict[str, Any]) -> List[Dict[str, float]]:
    """Per-tick HNDL snapshot of ONE real scenario (one key exchange on every link)."""
    from quam.scenarios.runner import build_providers
    from quam.core.config import ScenarioConfig
    from quam.core.orchestrator import Orchestrator
    from quam.core.loop_keys import HNDL_STATS

    cfg = ScenarioConfig.from_dict({
        "name": "hndl_exposure", "horizon_s": float(horizon_s), "n_microgrids": int(n_microgrids),
        "coordination": "centralized",
        "params": {"power_backend": "analytic", "pqc": pqc_cfg, "hndl": hndl_cfg},
    })
    providers = build_providers(power_backend="analytic", quantum_backend="analytic")
    trace: List[Dict[str, float]] = []

    def on_step(world) -> None:
        h = world.extra.get(HNDL_STATS, {}) or {}
        trace.append({
            "t_s": float(world.clock.t_s),
            "recoverable": float(h.get("recoverable_secret_bits", 0)),
            "qkd": float(h.get("qkd_secret_bits_recoverable", 0)),
            "harvested": float(h.get("harvested_secret_bits", 0)),
        })

    Orchestrator(cfg, providers, on_step=on_step).run()
    return trace


def hndl_exposure_curve(horizon_s: float = 20.0, crqc_epoch_s: float = 10.0,
                        n_microgrids: int = 3,
                        pqc_break_epoch_s: Optional[float] = 15.0) -> List[Dict[str, float]]:
    """Curve 1: per-tick recoverable secret bits for each key exchange.

    Three real scenarios on identical links, harvested by the same adversary:

    * ``classical_secret_bits_recoverable`` -- the link keyed by X25519 (today's TLS).
      Steps up at ``crqc_epoch_s`` to the WHOLE harvest (retroactive).
    * ``pqc_secret_bits_recoverable`` -- the ML-KEM link with only a CRQC. Stays 0.
    * ``pqc_whatif_secret_bits_recoverable`` -- the ML-KEM link in the opt-in what-if
      where Module-LWE falls at ``pqc_break_epoch_s`` (None = omit, stays 0).
    * ``qkd_secret_bits_recoverable`` -- 0 at every tick, structurally.
    """
    hndl = {"crqc_epoch_s": float(crqc_epoch_s)}
    classical = _hndl_trace(horizon_s, n_microgrids, {"key_exchange": "X25519"}, hndl)
    # ``True`` arms the ML-KEM ledger (an empty dict would be falsy and leave it inert).
    pqc = _hndl_trace(horizon_s, n_microgrids, True, hndl)
    if pqc_break_epoch_s is not None:
        whatif = _hndl_trace(horizon_s, n_microgrids, True,
                             dict(hndl, pqc_break_epoch_s=float(pqc_break_epoch_s)))
    else:
        whatif = [dict(p, recoverable=0.0) for p in pqc]
    curve: List[Dict[str, float]] = []
    for c, q, w in zip(classical, pqc, whatif):
        curve.append({
            "t_s": c["t_s"],
            "harvested_secret_bits": c["harvested"],
            "classical_secret_bits_recoverable": c["recoverable"],
            "pqc_secret_bits_recoverable": q["recoverable"],
            "pqc_whatif_secret_bits_recoverable": w["recoverable"],
            "qkd_secret_bits_recoverable": max(c["qkd"], q["qkd"], w["qkd"]),
        })
    return curve


def _fmt_bool(b) -> str:
    return "—" if b is None else ("YES" if b else "no")


def main() -> int:
    t = build_comparison_table()
    print(f"=== classical / PQC / QKD scorecard  (PQC = {t['kem_paramset']} + {t['sig_paramset']}) ===")
    print(f"  {'axis':38s} | {'classical':>10s} | {'QKD (BB84)':>22s} | {'PQC':>14s}")
    rows = t["rows"]
    def show(axis, fmt=str):
        r = rows[axis]
        print(f"  {axis:38s} | {fmt(r.get('classical')):>10} | {fmt(r['qkd']):>22} | {fmt(r['pqc']):>14}")
    show("key_estab_op_latency_us")
    show("auth_sign_latency_us")
    show("auth_verify_latency_us")
    show("handshake_wire_bytes")
    show("signature_bytes")
    show("forward_secure_vs_crqc", _fmt_bool)
    show("no_hardness_assumption", _fmt_bool)
    show("robust_vs_qkd_dos", _fmt_bool)
    show("authentication_from_nothing", _fmt_bool)
    print(f"  VERDICT: {t['verdict']}")

    print("\n=== Curve 1: HNDL exposure (recoverable secret bits vs time; CRQC at 10 s, "
          "ML-KEM what-if break at 15 s) ===")
    for pt in hndl_exposure_curve():
        print(f"  t={pt['t_s']:5.1f}s  classical={pt['classical_secret_bits_recoverable']:6.0f} "
              f"PQC={pt['pqc_secret_bits_recoverable']:6.0f} "
              f"PQC(what-if)={pt['pqc_whatif_secret_bits_recoverable']:6.0f} "
              f"QKD={pt['qkd_secret_bits_recoverable']:4.0f}")

    print("\n=== Curve 2: DoS-robustness (established rate vs QBER) ===")
    print("  (CAPTION: the point is the SHAPE — QKD collapses to 0 under a QBER flood, PQC is flat.")
    print("   Magnitudes are illustrative: QKD base 1e6 bps is a PROJECT-OWN metro anchor; PQC's")
    print("   256 bps is handshake-period-limited (1 s), far below its ~Mbps compute ceiling.)")
    for pt in dos_robustness_curve():
        print(f"  QBER={pt['qber']:.2f}  QKD={pt['qkd_rate_bps']:10.0f} bps  "
              f"PQC={pt['pqc_rate_bps']:8.0f} bps  (PQC compute ceiling {pt['pqc_compute_ceiling_bps']:,.0f} bps)")

    print("\n=== Curve 3: cost vs parameter set ===")
    for pt in cost_vs_paramset():
        print(f"  cat{pt['category']} {pt['kem']:12s}+{pt['sig']:10s} handshake={pt['handshake_wire_bytes']:5d}B "
              f"sig={pt['signature_bytes']:5d}B kem_lat={pt['kem_handshake_latency_us']:6.1f}µs "
              f"sign_lat={pt['sig_sign_latency_us']:6.1f}µs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
