"""Self-test for the pure QMA WC-MAC math (``qma_math.py``).

Standalone, no ``WorldState``/``Protocol``/scenario dependency. Proves the
cryptographic properties claimed
for the 2-party Wegman–Carter ITS-MAC:

  1. Genuine tag/verify round-trips succeed (a correctly-tagged measurement
     verifies -> admitted).
  2. **Any perturbation of the measurement vector breaks verification** — the
     information-theoretic content-integrity property that lets QMA reject an
     FDI bias ``a != 0`` the χ² test is blind to (T1's motivation). This is
     MAC-structural (forgery <= 2^-n), not a statistical after-the-fact catch.
  3. A tag made with the wrong hash key, or a wrong/guessed one-time pad, does
     NOT verify — unforgeability without the shared secret.
  4. The one-time pad is fresh per message (reuse would break ITS security):
     tagging two messages draws distinct pads.
  5. ``serialize_measurement`` is deterministic (numpy array == list), content-
     sensitive, and rejects non-finite input; sub-quantization jitter leaves the
     bytes (and tag) unchanged (the resolution never masks a real bias).
  6. The cited key accounting: n=128, one fresh OTP (128 bits) per measurement.

Run:  python3 -m quam.quantum.primitives._selftest_qma_math
"""
from __future__ import annotations

import random

from .qma_math import (
    QMA_N_BITS,
    QMA_FIXED_POINT_SCALE,
    const_time_eq,
    default_poly,
    qma_key_bits_required,
    serialize_measurement,
    wc_mac_tag,
    wc_mac_verify,
)


def _fresh(seed: int, n_bits: int):
    rng = random.Random(seed)
    n_bytes = n_bits // 8
    poly = default_poly(rng, n_bits)
    key_x = bytes(rng.getrandbits(8) for _ in range(n_bytes))
    return rng, poly, key_x


def _otp(rng: random.Random, n_bits: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(n_bits // 8))


def _check_key_accounting() -> None:
    assert QMA_N_BITS == 128, f"expected cited n=128, got {QMA_N_BITS}"
    assert qma_key_bits_required() == 128, f"expected 128 OTP bits, got {qma_key_bits_required()}"
    print("[1] cited key accounting: n=128 -> one fresh 128-bit OTP per measurement OK")


def _check_genuine_roundtrip(n_bits: int) -> None:
    rng, poly, key_x = _fresh(seed=1, n_bits=n_bits)
    z = [0.12, -0.34, 0.56, 1.01, -0.02]
    msg = serialize_measurement(z)
    otp = _otp(rng, n_bits)
    tag = wc_mac_tag(msg, key_x, poly, otp, n_bits)
    assert len(tag) == n_bits // 8
    assert wc_mac_verify(msg, tag, key_x, poly, otp, n_bits), "genuine verify failed"
    print(f"[2] genuine tag/verify round-trip (n={n_bits}): admitted OK")


def _check_perturbation_breaks(n_bits: int) -> None:
    rng, poly, key_x = _fresh(seed=2, n_bits=n_bits)
    z = [0.20, -0.11, 0.44, -0.07, 0.90, 0.33]
    otp = _otp(rng, n_bits)
    tag = wc_mac_tag(serialize_measurement(z), key_x, poly, otp, n_bits)

    # Perturb each element by a physically-meaningful amount (>> quantization);
    # every one must break verification against the original tag+otp. This is the
    # exact "a FDI bias a!=0 fails the MAC" property that closes T1.
    n_break = 0
    for i in range(len(z)):
        z2 = list(z)
        z2[i] += 1e-3
        if not wc_mac_verify(serialize_measurement(z2), tag, key_x, poly, otp, n_bits):
            n_break += 1
    assert n_break == len(z), f"only {n_break}/{len(z)} perturbations broke verification"
    print(f"[3] content-integrity (n={n_bits}): {n_break}/{len(z)} measurement "
          f"perturbations (1e-3) break the MAC -> FDI a!=0 rejected OK")


def _check_unforgeable(n_bits: int) -> None:
    rng, poly, key_x = _fresh(seed=3, n_bits=n_bits)
    z = [0.5, -0.5, 0.25]
    msg = serialize_measurement(z)
    otp = _otp(rng, n_bits)
    tag = wc_mac_tag(msg, key_x, poly, otp, n_bits)

    # Wrong hash key (a forger without the shared secret key_x).
    key_wrong = bytes(rng.getrandbits(8) for _ in range(n_bits // 8))
    assert not wc_mac_verify(msg, tag, key_wrong, poly, otp, n_bits), "wrong key verified"

    # Wrong / guessed one-time pad (the per-message ITS secret).
    otp_wrong = _otp(rng, n_bits)
    assert not wc_mac_verify(msg, tag, key_x, poly, otp_wrong, n_bits), "wrong otp verified"
    forged = wc_mac_tag(msg, key_x, poly, otp_wrong, n_bits)   # forger guesses a pad
    assert not wc_mac_verify(msg, forged, key_x, poly, otp, n_bits), "forged tag verified"
    print(f"[4] unforgeability (n={n_bits}): wrong key / wrong+guessed OTP REJECTED OK")


def _check_fresh_pad(n_bits: int) -> None:
    rng, poly, key_x = _fresh(seed=4, n_bits=n_bits)
    z = [1.0, 2.0, 3.0]
    msg = serialize_measurement(z)
    otp1, otp2 = _otp(rng, n_bits), _otp(rng, n_bits)
    assert otp1 != otp2, "two draws produced the same pad (RNG degenerate)"
    t1 = wc_mac_tag(msg, key_x, poly, otp1, n_bits)
    t2 = wc_mac_tag(msg, key_x, poly, otp2, n_bits)
    assert t1 != t2, "same message under distinct fresh pads produced identical tags"
    # The SAME message+pad is deterministic (verifier reproduces the tag).
    assert wc_mac_tag(msg, key_x, poly, otp1, n_bits) == t1
    print(f"[5] fresh-pad ITS (n={n_bits}): distinct per-message pads -> distinct tags; "
          f"same (msg,pad) deterministic OK")


def _check_serialize() -> None:
    import numpy as np

    z = [0.12, -0.34, 0.56]
    # numpy array and python list serialize identically (deterministic across types).
    assert serialize_measurement(np.array(z)) == serialize_measurement(z), "np != list"
    assert serialize_measurement(z) == serialize_measurement(z), "non-deterministic"
    # content sensitivity above the quantization resolution.
    z2 = list(z); z2[0] += 1.0 / QMA_FIXED_POINT_SCALE * 4
    assert serialize_measurement(z) != serialize_measurement(z2), "insensitive to real change"
    # sub-quantization jitter leaves the bytes unchanged (resolution never masks a bias).
    z3 = list(z); z3[0] += 1e-12
    assert serialize_measurement(z) == serialize_measurement(z3), "sub-quant jitter changed bytes"
    # non-finite input is a malformed measurement -> ValueError.
    for bad in (float("nan"), float("inf"), float("-inf")):
        try:
            serialize_measurement([0.0, bad])
            raise AssertionError(f"non-finite {bad} did not raise")
        except ValueError:
            pass
    print("[6] serialize_measurement: np==list, deterministic, content-sensitive, "
          "sub-quant-stable, rejects non-finite OK")


def _check_const_time_eq() -> None:
    assert const_time_eq(b"abcd", b"abcd")
    assert not const_time_eq(b"abcd", b"abce")
    assert not const_time_eq(b"abc", b"abcd")   # length mismatch
    print("[7] const_time_eq: equal/unequal/length-mismatch OK")


def main() -> int:
    _check_key_accounting()
    _check_serialize()
    _check_const_time_eq()
    for n_bits in (16, 32, 128):  # small sizes for speed + the real production size
        _check_genuine_roundtrip(n_bits)
        _check_perturbation_breaks(n_bits)
        _check_unforgeable(n_bits)
        _check_fresh_pad(n_bits)
    print("QMA MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
