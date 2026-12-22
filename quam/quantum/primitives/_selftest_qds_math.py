"""Self-test for the pure OTUH-QDS math (``qds_math.py``).

Standalone, no ``WorldState``/``Protocol``/scenario dependency. Proves the
expected cryptographic properties:

  1. Genuine sign/verify round-trips succeed for BOTH verifiers (Bob and
     Charlie), independently, using the symmetric ``qds_verify``.
  2. **Any single bit-flip in the signed document breaks verification** — the
     information-theoretic content-integrity property that is QDS's entire
     reason for existing (T3's motivation).
  3. A party without genuine key-share material (a forger) cannot produce a
     signature that verifies — unforgeability.
  4. Determinism: same inputs (doc, keys, poly-generation RNG seed) produce
     bit-identical signatures across independent runs.
  5. The cited 384-bit (n=128) key accounting is exactly what
     ``qds_key_bits_required()`` returns.

Run:  python3 -m quam.quantum.primitives._selftest_qds_math
"""
from __future__ import annotations

import random

from .qds_math import (
    QDS_N_BITS,
    QDSKeyShare,
    combine_shares,
    derive_key_shares,
    qds_key_bits_required,
    qds_sign,
    qds_verify,
    toeplitz_hash,
    irreducible_polynomial,
)


def _fresh_triple(seed: int, n_bits: int):
    rng = random.Random(seed)
    n_bytes = n_bits // 8
    x_a = bytes(rng.getrandbits(8) for _ in range(n_bytes))
    y_a = bytes(rng.getrandbits(8) for _ in range(2 * n_bytes))
    return derive_key_shares(x_a, y_a, rng, n_bits=n_bits), rng


def _check_384_bits() -> None:
    assert QDS_N_BITS == 128, f"expected cited n=128, got {QDS_N_BITS}"
    assert qds_key_bits_required() == 384, f"expected 384 bits, got {qds_key_bits_required()}"
    print("[1] cited key accounting: n=128 -> 384 bits/signature OK")


def _check_genuine_roundtrip(n_bits: int) -> None:
    (alice, bob, charlie), rng = _fresh_triple(seed=1, n_bits=n_bits)
    doc = b"CONTROL_SETPOINT|mgcc.mg0->der_ctrl.mg1.0|forced_shed_frac=0.75|t=100"
    sig = qds_sign(doc, alice, rng, n_bits=n_bits)

    kx_bob = combine_shares(bob.x, charlie.x)
    ky_bob = combine_shares(bob.y, charlie.y)
    assert qds_verify(sig, doc, kx_bob, ky_bob, n_bits=n_bits), "Bob failed genuine verify"

    kx_charlie = combine_shares(charlie.x, bob.x)
    ky_charlie = combine_shares(charlie.y, bob.y)
    assert qds_verify(sig, doc, kx_charlie, ky_charlie, n_bits=n_bits), "Charlie failed genuine verify"

    # Reconstructed key material must actually agree with Alice's own key
    # (the secret-sharing relation X_a = X_b ^ X_c, Y_a = Y_b ^ Y_c holds).
    assert kx_bob == alice.x and kx_charlie == alice.x
    assert ky_bob == alice.y and ky_charlie == alice.y
    print(f"[2] genuine sign/verify round-trip (n={n_bits}): Bob + Charlie both accept OK")


def _check_bitflip_breaks_verification(n_bits: int) -> None:
    (alice, bob, charlie), rng = _fresh_triple(seed=2, n_bits=n_bits)
    doc = bytearray(b"CONTROL_SETPOINT|forced_shed_frac=0.20|mg0->mg1|t=200")
    sig = qds_sign(bytes(doc), alice, rng, n_bits=n_bits)
    kx = combine_shares(bob.x, charlie.x)
    ky = combine_shares(bob.y, charlie.y)
    assert qds_verify(sig, bytes(doc), kx, ky, n_bits=n_bits)

    # Flip exactly one bit anywhere in the document; verification must fail.
    n_failed = 0
    n_flips_tested = min(len(doc) * 8, 64)  # sample bit positions for speed
    for bit_idx in range(n_flips_tested):
        tampered = bytearray(doc)
        byte_i, bit_i = divmod(bit_idx, 8)
        tampered[byte_i] ^= (1 << bit_i)
        ok = qds_verify(sig, bytes(tampered), kx, ky, n_bits=n_bits)
        if not ok:
            n_failed += 1
    assert n_failed == n_flips_tested, (
        f"expected ALL {n_flips_tested} single-bit-flips to break verification, "
        f"only {n_failed} did"
    )
    print(f"[3] bit-flip sensitivity: {n_flips_tested}/{n_flips_tested} single-bit "
          f"document tampers break verification OK (content-integrity property)")


def _check_unforgeability(n_bits: int) -> None:
    (alice, bob, charlie), rng = _fresh_triple(seed=3, n_bits=n_bits)
    doc = b"PRIORITY_ACTION|island_now|mg2"

    # A forger without Alice's real key material signs the SAME document.
    n_bytes = n_bits // 8
    forged_x = bytes(rng.getrandbits(8) for _ in range(n_bytes))
    forged_y = bytes(rng.getrandbits(8) for _ in range(2 * n_bytes))
    forged_key = QDSKeyShare(x=forged_x, y=forged_y)
    forged_sig = qds_sign(doc, forged_key, rng, n_bits=n_bits)

    kx_bob = combine_shares(bob.x, charlie.x)
    ky_bob = combine_shares(bob.y, charlie.y)
    ok = qds_verify(forged_sig, doc, kx_bob, ky_bob, n_bits=n_bits)
    assert not ok, "forged signature (wrong key material) incorrectly verified"
    print("[4] unforgeability: signature from wrong key material REJECTED by Bob OK")


def _check_determinism(n_bits: int) -> None:
    doc = b"CONTROL_SETPOINT|forced_shed_frac=0.30|mg0->mg2|t=50"

    def _run():
        rng = random.Random(999)
        n_bytes = n_bits // 8
        x_a = bytes(rng.getrandbits(8) for _ in range(n_bytes))
        y_a = bytes(rng.getrandbits(8) for _ in range(2 * n_bytes))
        alice, _, _ = derive_key_shares(x_a, y_a, rng, n_bits=n_bits)
        sign_rng = random.Random(555)
        sig = qds_sign(doc, alice, sign_rng, n_bits=n_bits)
        return sig

    sig1 = _run()
    sig2 = _run()
    assert sig1.sig == sig2.sig, "signature not deterministic across identical-seed runs"
    assert sig1.p_masked == sig2.p_masked
    assert sig1.doc == sig2.doc
    print("[5] determinism: identical seeds -> bit-identical signature bytes OK")


def _check_toeplitz_hash_basic() -> None:
    rng = random.Random(11)
    n = 32
    poly = irreducible_polynomial(n, rng)
    key_x = bytes(rng.getrandbits(8) for _ in range(n // 8))
    h_empty = toeplitz_hash(b"", key_x, poly, n)
    assert len(h_empty) == n // 8
    h1 = toeplitz_hash(b"hello world", key_x, poly, n)
    h2 = toeplitz_hash(b"hello world", key_x, poly, n)
    assert h1 == h2
    h3 = toeplitz_hash(b"hello worle", key_x, poly, n)  # 1 char differs
    assert h1 != h3
    print("[6] toeplitz_hash basic sanity (deterministic, content-sensitive) OK")


def main() -> int:
    _check_384_bits()
    _check_toeplitz_hash_basic()
    for n_bits in (16, 32, 128):  # small sizes for speed + the real production size
        _check_genuine_roundtrip(n_bits)
        _check_bitflip_breaks_verification(n_bits)
        _check_unforgeability(n_bits)
        _check_determinism(n_bits)
    print("QDS MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
