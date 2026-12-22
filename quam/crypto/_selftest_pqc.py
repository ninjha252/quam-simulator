"""Integration self-test for the PQC baseline + HNDL adversary.

Proves the acceptance criteria against
the REAL provider chain (``quam.scenarios.runner.build_providers``): the PQC channel
works with its cited cost model; the HNDL adversary retro-breaks the PQC channel's
confidentiality but the QKD channel stays secure; the QKD-vs-PQC comparison is
quantified; and the discipline gates (byte-identity, no ground-truth peeking,
determinism) hold. Mirrors ``_selftest_qma.py``: ``main() -> int`` + "... SELFTEST OK".

Checks:
  1. (A) PQC channel works with its cost model — the ledger grows monotonically; the
     per-handshake harvestable ciphertext = 1088 B and wire bytes = 2272 B (ML-KEM-768
     [CITED]); the cumulative compute latency == sessions × cited handshake latency.
  2. (A) Modeled ML-DSA admit/reject (unit-level, the auth-cost row): a valid modeled
     signature verifies; a tampered doc / forged / absent tag are rejected.
  3. (B) HNDL. The CRQC retro-breaks the CLASSICAL X25519 link
     (0 before the epoch, the whole pre-epoch harvest at it: RETROACTIVE), and does
     NOT break the ML-KEM link (0 at every tick through the CRQC epoch). ML-KEM falls
     only in the opt-in what-if, exactly at pqc_break_epoch_s. The classical ledger
     carries the RFC 8446 64 B/handshake of key shares.
  4. (B) QKD stays secure: qkd_secret_bits_recoverable == 0 at EVERY tick (structural).
  5. (C) Quantified comparison: forward-secure vs CRQC {classical:no, PQC:yes,
     QKD:yes}; no hardness assumption {classical:no, PQC:no, QKD:yes}; DoS-robust
     {QKD:no, PQC:yes}; the DoS curve shows QKD→0 at high QBER while PQC is flat.
  6. (D1) Byte-identity: arming params["pqc"]+["hndl"] leaves the whole numeric summary
     byte-identical to baseline (independent seam, no power/message coupling).
  7. (D2) No ground-truth peeking: AST check that pqc_math/pqc/hndl + PQCProvider +
     HNDLThreatProvider never reference is_attack/attack_label.
  8. (D3) Determinism: identical armed configs reproduce the PQC ledger + HNDL snapshot.

Run:  python3 -m quam.crypto._selftest_pqc
"""
from __future__ import annotations

import inspect
import random

from quam.crypto import pqc_math as pm


_BASE = {"name": "pqc_it", "horizon_s": 20.0, "n_microgrids": 3,
         "coordination": "centralized", "params": {"power_backend": "analytic"}}


def _run(pqc=None, hndl=None) -> dict:
    from quam.scenarios.runner import run_scenario
    ov = dict(_BASE)
    ov["params"] = dict(_BASE["params"])
    if pqc is not None:
        ov["params"]["pqc"] = pqc
    if hndl is not None:
        ov["params"]["hndl"] = hndl
    return run_scenario(ov)


def _check_pqc_cost_model() -> None:
    from quam.analysis.pqc_compare import hndl_exposure_curve

    s = _run(pqc=True)
    led = s["pqc_stats"]
    assert led.get("kem_paramset") == "ML-KEM-768" and led.get("sig_paramset") == "ML-DSA-65"
    assert led["harvestable_ciphertext_bytes_per_handshake"] == 1088
    links = led["links"]
    assert set(links) == {"mg0-mg1", "mg1-mg2"}, f"unexpected links {set(links)}"
    for link, v in links.items():
        n = v["sessions"]
        assert n > 0
        # Cited per-handshake sizes (ML-KEM-768).
        assert v["harvestable_ciphertext_bytes"] == n * 1088, v
        assert v["handshake_wire_bytes"] == n * 2272, v
        # Cited compute latency (exact float, cycles/clock).
        expect_lat = n * pm.kem_handshake_latency_s("ML-KEM-768")
        assert abs(v["handshake_latency_s"] - expect_lat) < 1e-15, v
        assert v["established_secret_bits"] == n * 256, v

    # Monotone growth over the run (a genuine per-tick ledger, not a one-shot).
    curve = hndl_exposure_curve(horizon_s=20.0, crqc_epoch_s=10.0)
    harvested = [pt["harvested_secret_bits"] for pt in curve]
    assert all(b <= a for b, a in zip(harvested, harvested[1:])), "harvest not monotone"
    assert harvested[-1] > harvested[0] > 0, harvested[:3]
    print(f"[1] PQC channel works with its cost model: ledger grows monotonically; "
          f"harvestable ct=1088 B/handshake, wire=2272 B/handshake, latency=cited "
          f"(ML-KEM-768); total established={led['total_established_secret_bits']} bits OK")


def _check_modeled_auth() -> None:
    from quam.crypto.pqc import PQCAuthorizer

    a = PQCAuthorizer()
    a.setup_keys(random.Random(7))
    doc = b"CONTROL_SETPOINT mg0->mg1 shed=0.10"
    sig = a.sign_command(doc)
    assert sig is not None and "pqc_sig" in sig
    # The cost row is the CITED ML-DSA figure.
    assert sig["sig_bytes"] == 3309 and sig["sig_paramset"] == "ML-DSA-65"
    assert abs(sig["sign_latency_s"] - 529106 / 2.6e9) < 1e-15
    # Admit: valid signature verifies.
    assert a.verify_command(sig, doc) is True, "valid modeled signature was not admitted"
    # Reject: tampered doc.
    assert a.verify_command(sig, b"CONTROL_SETPOINT mg0->mg1 shed=0.90") is False, "tamper admitted"
    # Reject: forged tag.
    forged = dict(sig); forged["pqc_sig"] = "00" * (128 // 8)
    assert a.verify_command(forged, doc) is False, "forged tag admitted"
    # Reject: absent / malformed tag.
    assert a.verify_command({}, doc) is False
    assert a.verify_command("not-a-dict", doc) is False
    print("[2] modeled ML-DSA admit/reject: valid sig ADMITTED; tampered doc + forged tag + "
          "absent tag REJECTED; charges cited ML-DSA-65 cost (3309 B, sign 203.5 µs) OK")


def _check_hndl_retro_break() -> None:
    from quam.analysis.pqc_compare import hndl_exposure_curve

    epoch, whatif = 10.0, 15.0
    curve = hndl_exposure_curve(horizon_s=20.0, crqc_epoch_s=epoch, pqc_break_epoch_s=whatif)
    pre = [pt for pt in curve if pt["t_s"] < epoch]
    post = [pt for pt in curve if pt["t_s"] >= epoch]
    assert pre and post, "run did not straddle the CRQC epoch"
    # Harvesting happened before the epoch (harvest-now).
    assert pre[-1]["harvested_secret_bits"] > 0, "no pre-epoch harvest"

    # (B1) classical X25519: 0 before the CRQC, > 0 at and after it.
    assert all(pt["classical_secret_bits_recoverable"] == 0 for pt in pre), "classical exposed pre-CRQC"
    assert all(pt["classical_secret_bits_recoverable"] > 0 for pt in post), "CRQC did not break X25519"
    # (B2) THE I1 GUARD: a CRQC alone never exposes ML-KEM.
    assert all(pt["pqc_secret_bits_recoverable"] == 0 for pt in curve), (
        "a CRQC exposed ML-KEM -- a known modeling error (FIPS 203: believed secure against "
        "adversaries who possess a quantum computer)")
    # (B3) the opt-in what-if exposes ML-KEM exactly at its own break epoch.
    assert all(pt["pqc_whatif_secret_bits_recoverable"] == 0 for pt in curve if pt["t_s"] < whatif)
    assert all(pt["pqc_whatif_secret_bits_recoverable"] > 0 for pt in curve if pt["t_s"] >= whatif)

    # (B4) retroactive: the pre-epoch classical harvest is what becomes recoverable.
    s = _run(pqc={"key_exchange": "X25519"}, hndl={"crqc_epoch_s": epoch})
    h = s["hndl_stats"]
    assert h["kex_scheme"] == "X25519" and h["kex_family"] == "classical"
    assert h["break_cause"] == "crqc_shor"
    before = h["harvested_before_break_bits"]
    assert before > 0, "no bits recorded before the CRQC epoch"
    first_post = post[0]["classical_secret_bits_recoverable"]
    assert first_post >= before, (
        f"retroactive break should expose >= the pre-epoch record: {first_post} < {before}")
    # The classical ledger carries RFC 8446 key shares, not the ML-KEM ciphertext.
    led = s["pqc_stats"]
    assert led["harvestable_ciphertext_bytes_per_handshake"] == 64
    for v in led["links"].values():
        assert v["harvestable_ciphertext_bytes"] == 64 * v["sessions"]
        assert v["established_secret_bits"] == 256 * v["sessions"]
    # And the ML-KEM run reports it survived the CRQC for the right reason.
    k = _run(pqc=True, hndl={"crqc_epoch_s": epoch})["hndl_stats"]
    assert k["crqc_active"] is True and k["recoverable_secret_bits"] == 0 and k["break_cause"] is None
    print(f"[3] HNDL (I1-corrected): the CRQC at {epoch:.0f}s retro-breaks the classical X25519 "
          f"link (0 before -> {first_post:.0f} >= pre-epoch record {before:.0f}, RETROACTIVE; "
          f"64 B key shares/handshake) but leaves ML-KEM at 0 through it (FIPS 203); ML-KEM "
          f"falls only in the opt-in what-if at {whatif:.0f}s OK")


def _check_qkd_secure() -> None:
    from quam.analysis.pqc_compare import hndl_exposure_curve
    curve = hndl_exposure_curve(horizon_s=20.0, crqc_epoch_s=10.0)
    assert all(pt["qkd_secret_bits_recoverable"] == 0 for pt in curve), "QKD exposed a bit!"
    # Structural: the HNDL snapshot names why (no harvestable QKD ciphertext ledger).
    s = _run(pqc=True, hndl={"crqc_epoch_s": 10.0})
    assert s["hndl_stats"]["qkd_secret_bits_recoverable"] == 0
    assert "information-theoretic" in s["hndl_stats"]["qkd_immunity_reason"]
    print("[4] QKD stays secure: qkd_secret_bits_recoverable == 0 at EVERY tick (structural — "
          "no harvestable key-bearing ciphertext; information-theoretic forward secrecy) OK")


def _check_comparison() -> None:
    from quam.analysis.pqc_compare import build_comparison_table, dos_robustness_curve

    t = build_comparison_table()
    rows = t["rows"]
    # The decisive rows.
    fs = rows["forward_secure_vs_crqc"]
    assert fs["classical"] is False and fs["pqc"] is True and fs["qkd"] is True, fs
    na = rows["no_hardness_assumption"]
    assert na["classical"] is False and na["pqc"] is False and na["qkd"] is True, na
    assert "forward_secure_vs_hndl" not in rows, "the retracted row is back"
    assert rows["robust_vs_qkd_dos"]["qkd"] is False and rows["robust_vs_qkd_dos"]["pqc"] is True
    # Cited cost numbers present.
    assert rows["handshake_wire_bytes"]["pqc"] == 2272 and rows["signature_bytes"]["pqc"] == 3309
    assert rows["signature_bytes"]["qkd"] == 48  # QDS 384-bit signature
    # DoS curve: QKD collapses at high QBER, PQC flat.
    dos = dos_robustness_curve()
    q0 = next(p for p in dos if p["qber"] == 0.0)
    q_high = next(p for p in dos if p["qber"] >= 0.12)
    assert q0["qkd_rate_bps"] > 0 and q_high["qkd_rate_bps"] == 0.0, "QKD did not collapse under DoS"
    assert q0["pqc_rate_bps"] == q_high["pqc_rate_bps"] > 0, "PQC rate should be QBER-independent"
    print("[5] quantified comparison: forward-secure vs CRQC {classical:no, PQC:yes, QKD:yes}; "
          "no hardness assumption {classical:no, PQC:no, QKD:yes}; DoS-robust {QKD:no, PQC:yes}; "
          "DoS curve QKD→0 at QBER≥0.12 while PQC flat OK")


def _check_byte_identity() -> None:
    base = _run()
    armed = _run(pqc=True, hndl={"crqc_epoch_s": 10.0})
    numeric = [k for k in base if isinstance(base[k], (int, float))]
    for k in numeric:
        assert base[k] == armed[k], (
            f"arming PQC+HNDL changed a physical metric {k!r}: {base[k]} -> {armed[k]} "
            f"(the PQC providers must be on an INDEPENDENT seam)"
        )
    # And the ledgers ARE populated in the armed run (proves it did real work).
    assert armed["pqc_stats"].get("total_established_secret_bits", 0) > 0
    assert armed["hndl_stats"].get("harvested_secret_bits", 0) > 0
    print(f"[6] byte-identity: arming PQC+HNDL leaves ALL {len(numeric)} numeric summary "
          f"metrics unchanged (independent seam) while the PQC/HNDL ledgers populate OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    import ast
    tree = ast.parse(src)
    return [node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in attr_names]


def _check_no_ground_truth_peeking() -> None:
    from quam.crypto import pqc_math, pqc as pqc_wiring
    from quam.threats import hndl as hndl_mod
    from quam.scenarios.runner import PQCProvider
    from quam.threats.hndl import HNDLThreatProvider

    targets = [
        ("pqc_math.py", pqc_math), ("pqc.py", pqc_wiring), ("hndl.py", hndl_mod),
    ]
    for label, mod in targets:
        hits = _attribute_accesses(inspect.getsource(mod), {"is_attack", "attack_label"})
        assert not hits, f"{label} has REAL attribute access(es) to {hits} (ground-truth peeking)"
    for label, cls in (("PQCProvider", PQCProvider), ("HNDLThreatProvider", HNDLThreatProvider)):
        hits = _attribute_accesses(inspect.getsource(cls), {"is_attack", "attack_label"})
        assert not hits, f"{label} has REAL attribute access(es) to {hits}"
    print("[7] no ground-truth peeking: pqc_math/pqc/hndl + PQCProvider + HNDLThreatProvider "
          "have ZERO real attribute-access to is_attack/attack_label (AST-based) OK")


def _check_determinism() -> None:
    d1 = _run(pqc=True, hndl={"crqc_epoch_s": 10.0})
    d2 = _run(pqc=True, hndl={"crqc_epoch_s": 10.0})
    assert d1["pqc_stats"] == d2["pqc_stats"], "PQC ledger not deterministic"
    assert d1["hndl_stats"] == d2["hndl_stats"], "HNDL snapshot not deterministic"
    print("[8] determinism: identical armed configs reproduce the PQC ledger + HNDL snapshot OK")


def main() -> int:
    _check_pqc_cost_model()
    _check_modeled_auth()
    _check_hndl_retro_break()
    _check_qkd_secure()
    _check_comparison()
    _check_byte_identity()
    _check_no_ground_truth_peeking()
    _check_determinism()
    print("PQC SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
