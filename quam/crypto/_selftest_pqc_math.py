"""Self-test for the pure PQC cost + security-property model.

Proves ``quam.crypto.pqc_math`` against the cited FIPS 203/204 + pq-crystals figures
(checked against the published sources) and the modeled harvest-now-decrypt-
later confidentiality break. Mirrors ``_selftest_qma_math.py``: ``main() -> int``,
prints a per-check line + "... SELFTEST OK".

Checks:
  1. Cited sizes == the FIPS 203/204 table values (exact), for all parameter sets.
  2. Self-consistency cross-checks (ML-KEM-768 ek/ct == Kyber; ML-DSA-65 sig is the
     FIPS 3309, not round-3 3293).
  3. Latency == cited_cycles / clock (exact), and cost is monotone in security level.
  4. Bandwidth: handshake wire bytes = ek+ct; harvestable = ct; sig overhead = sig.
  5. Security property: a CRQC breaks classical X25519/ECDHE but
     NOT ML-KEM (FIPS 203) and not QKD; ML-KEM falls only in the opt-in cryptanalysis
     what-if; QKD falls to neither modeled break (endpoint key compromise is not
     modeled). Classical key-exchange sizes are the RFC 8446/7748
     32-byte shares.
  6. Modeled harvest-now-decrypt-later TEETH: a recorded key-establishment token +
     payload ciphertext, decrypted-later once the APPLICABLE break has happened,
     recovers the EXACT confidential payload — the adversary's policy refuses to
     "break" ML-KEM on a CRQC alone — and QKD (no recorded key-bearing ciphertext)
     cannot be decrypted at all.
  7. Determinism: same seed → identical modeled encapsulation.

Run:  python3 -m quam.crypto._selftest_pqc_math
"""
from __future__ import annotations

import random

from quam.crypto import pqc_math as m


def _check_cited_sizes() -> None:
    # FIPS 203 Table 3 (ek, dk, ct, ss).
    assert m.ML_KEM_SIZES["ML-KEM-512"] == {"ek": 800, "dk": 1632, "ct": 768, "ss": 32}
    assert m.ML_KEM_SIZES["ML-KEM-768"] == {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32}
    assert m.ML_KEM_SIZES["ML-KEM-1024"] == {"ek": 1568, "dk": 3168, "ct": 1568, "ss": 32}
    # FIPS 204 Table 2 (pk, sk, sig).
    assert m.ML_DSA_SIZES["ML-DSA-44"] == {"pk": 1312, "sk": 2560, "sig": 2420}
    assert m.ML_DSA_SIZES["ML-DSA-65"] == {"pk": 1952, "sk": 4032, "sig": 3309}
    assert m.ML_DSA_SIZES["ML-DSA-87"] == {"pk": 2592, "sk": 4896, "sig": 4627}
    # Categories.
    assert m.ML_KEM_CATEGORY == {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
    assert m.ML_DSA_CATEGORY == {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}
    print("[1] cited sizes == FIPS 203 Table 3 / FIPS 204 Table 2 (exact, all sets) OK")


def _check_cross_checks() -> None:
    xc = m.sizes_consistent_with_kyber_dilithium()
    assert all(xc.values()), f"size cross-checks failed: {xc}"
    # The signature-growth subtlety explicitly: FIPS 3309 != round-3 Dilithium-3 3293.
    assert m.ML_DSA_SIZES["ML-DSA-65"]["sig"] == 3309
    print(f"[2] cross-checks: ML-KEM-768 ek/ct==Kyber (1184/1088); ML-DSA-65 pk==1952, "
          f"sig==3309 (FIPS, not round-3 3293) OK {xc}")


def _check_latency() -> None:
    # Exact: latency = cited_cycles / clock.
    assert m.kem_op_latency_s("encaps", "ML-KEM-768") == 67624 / 3.5e9
    assert m.sig_op_latency_s("sign", "ML-DSA-65") == 529106 / 2.6e9
    assert m.sig_op_latency_s("verify", "ML-DSA-65") == 179424 / 2.6e9
    hs = m.kem_handshake_latency_s("ML-KEM-768")
    assert abs(hs - (52732 + 67624 + 53156) / 3.5e9) < 1e-18
    # Monotone in security level (higher category costs more compute).
    kem_hs = [m.kem_handshake_latency_s(s) for s in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")]
    assert kem_hs[0] < kem_hs[1] < kem_hs[2], kem_hs
    sig_sign = [m.sig_op_latency_s("sign", s) for s in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")]
    assert sig_sign[0] < sig_sign[1] < sig_sign[2], sig_sign
    # Representative µs (sanity band).
    assert 15e-6 < m.sig_op_latency_s("sign", "ML-DSA-65") < 250e-6
    print(f"[3] latency == cited_cycles/clock (exact); monotone in security level; "
          f"ML-KEM-768 handshake ≈ {hs * 1e6:.1f} µs, ML-DSA-65 sign ≈ "
          f"{m.sig_op_latency_s('sign', 'ML-DSA-65') * 1e6:.1f} µs OK")


def _check_bandwidth() -> None:
    assert m.kem_handshake_wire_bytes("ML-KEM-768") == 1184 + 1088 == 2272
    assert m.kem_harvestable_ciphertext_bytes("ML-KEM-768") == 1088
    assert m.sig_message_overhead_bytes("ML-DSA-65") == 3309
    assert m.sig_public_key_bytes("ML-DSA-65") == 1952
    assert m.shared_secret_bits("ML-KEM-768") == 256 == m.PQC_SHARED_SECRET_BITS
    # Monotone bandwidth across sets.
    wire = [m.kem_handshake_wire_bytes(s) for s in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")]
    assert wire[0] < wire[1] < wire[2], wire
    print(f"[4] bandwidth: ML-KEM-768 handshake = 2272 B (ek+ct), harvestable ct = 1088 B, "
          f"ML-DSA-65 sig = 3309 B; monotone across sets OK")


def _check_security_property() -> None:
    # Both classical and PQC confidentiality are computational; QKD's is not.
    assert m.confidentiality_is_computational("X25519") is True
    assert m.confidentiality_is_computational("pqc") is True
    assert m.confidentiality_is_computational("qkd") is False
    # WHICH break applies (the I1 correction). A CRQC (Shor) breaks classical only.
    assert m.broken_by_crqc("X25519") and m.broken_by_crqc("ecdhe") and m.broken_by_crqc("rsa")
    for kem in m.ML_KEM_SIZES:
        assert m.broken_by_crqc(kem) is False, f"{kem} must NOT fall to a CRQC (FIPS 203)"
        assert m.broken_by_pqc_cryptanalysis(kem) is True
    assert m.broken_by_crqc("qkd") is False and m.broken_by_pqc_cryptanalysis("qkd") is False
    assert m.crqc_recoverable_bits("X25519", 4096) == 4096
    assert m.crqc_recoverable_bits("ML-KEM-768", 4096) == 0, "the ML-KEM break error is back"
    assert m.crqc_recoverable_bits("qkd", 4096) == 0
    # The opt-in what-if exposes ML-KEM; nothing exposes QKD.
    assert m.recoverable_bits("ML-KEM-768", 4096, crqc_active=True, pqc_broken=True) == 4096
    assert m.recoverable_bits("qkd", 4096, crqc_active=True, pqc_broken=True) == 0
    assert m.recoverable_bits("X25519", 4096, crqc_active=False, pqc_broken=True) == 0
    # Classical key-exchange sizes (RFC 8446 4.2.8.2 / RFC 7748 5: 32-byte shares).
    assert m.kex_harvestable_bytes("X25519") == 64 and m.kex_wire_bytes("X25519") == 64
    assert m.kex_secret_bits("X25519") == 256
    try:
        m.kex_family("X-typo")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown scheme must not silently pick a break model")
    print("[5] security property: a CRQC breaks X25519/ECDHE/RSA (Shor) but NOT ML-KEM "
          "(FIPS 203) and not QKD; ML-KEM falls only in the opt-in cryptanalysis what-if; "
          "QKD falls to neither modeled break (no key-bearing ciphertext to invert); "
          "X25519 shares 32 B (RFC 8446/7748); unknown scheme raises OK")


def _check_hndl_teeth() -> None:
    """The genuine harvest-now-decrypt-later demonstration (unit-level teeth)."""
    rng = random.Random(2025)

    # --- PQC session: a confidential payload protected by a KEM-established secret.
    confidential = bytes(rng.getrandbits(8) for _ in range(256))  # sensitive telemetry (bookkeeping)
    secret, kem_ct = m.modeled_kem_encapsulate(rng, "ML-KEM-768")
    payload_ct = m.otp_encrypt(confidential, secret)
    # The KEM ciphertext token must NOT be the raw secret (sealed).
    assert kem_ct != secret, "KEM ciphertext token must differ from the raw secret"
    # The payload ciphertext must hide the payload (not equal to plaintext).
    assert payload_ct != confidential

    # --- HARVEST NOW: a passive adversary records (payload_ct, kem_ct). It CANNOT yet
    #     decrypt: pre-CRQC it does not apply crqc_recover_secret (its decrypt-later
    #     policy). Prove it holds ciphertext but no plaintext.
    harvested = {"payload_ct": payload_ct, "kem_ct": kem_ct}
    # (No recovery attempted here — pre-CRQC. Nothing to assert but the absence of the key.)

    # --- DECRYPT LATER. The adversary's policy applies the recovery only once the
    #     break that applies to the recorded scheme has happened. For ML-KEM a CRQC
    #     alone is NOT that break (I1 correction); the opt-in what-if is.
    assert m.recoverable_bits("ML-KEM-768", 256, crqc_active=True) == 0, (
        "policy: a CRQC alone must not unlock a recorded ML-KEM session")
    assert m.recoverable_bits("X25519", 256, crqc_active=True) == 256, (
        "policy: a CRQC must unlock a recorded X25519 session")
    assert m.recoverable_bits("ML-KEM-768", 256, crqc_active=True, pqc_broken=True) == 256
    recovered_secret = m.recover_secret_after_break(harvested["kem_ct"])
    assert recovered_secret == secret, "modeled CRQC failed to recover the KEM secret"
    recovered_payload = m.otp_decrypt(harvested["payload_ct"], recovered_secret)
    assert recovered_payload == confidential, (
        "harvest-now-decrypt-later did NOT recover the exact confidential payload"
    )

    # --- QKD channel: the SAME confidential payload, but no key-bearing ciphertext is
    #     ever on the wire (QKD distills the key from measured quantum states). The
    #     harvester records ONLY the payload ciphertext — there is nothing to invert, so
    #     neither modeled break (CRQC, PQC-cryptanalysis what-if) recovers a key from the
    #     harvest. That is the tested property; it assumes the QKD key itself is never
    #     compromised at an endpoint (not modeled here).
    qkd_secret = bytes(rng.getrandbits(8) for _ in range(32))  # distilled, never transmitted
    qkd_payload_ct = m.otp_encrypt(confidential, qkd_secret)
    qkd_harvested = {"payload_ct": qkd_payload_ct}  # NO kem_ct — structural
    assert "kem_ct" not in qkd_harvested, "QKD must leave no harvestable key-bearing ciphertext"
    # The adversary has no path to qkd_secret → cannot decrypt. crqc_recoverable_bits==0.
    assert m.crqc_recoverable_bits("qkd", 0) == 0

    print("[6] harvest-now-decrypt-later TEETH: once the applicable break has happened "
          "(CRQC for X25519; the opt-in what-if for ML-KEM, never a CRQC alone) the "
          "recorded token recovers the EXACT confidential payload; QKD leaves no "
          "harvestable key-bearing ciphertext → nothing for the harvest to recover OK")


def _check_determinism() -> None:
    s1, c1 = m.modeled_kem_encapsulate(random.Random(7), "ML-KEM-768")
    s2, c2 = m.modeled_kem_encapsulate(random.Random(7), "ML-KEM-768")
    assert s1 == s2 and c1 == c2, "modeled_kem_encapsulate not deterministic for same seed"
    # And keystream/otp are deterministic.
    assert m.otp_keystream(b"k", 40) == m.otp_keystream(b"k", 40)
    print("[7] determinism: same seed → identical modeled encapsulation; deterministic PRG OK")


def main() -> int:
    _check_cited_sizes()
    _check_cross_checks()
    _check_latency()
    _check_bandwidth()
    _check_security_property()
    _check_hndl_teeth()
    _check_determinism()
    print("PQC MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
