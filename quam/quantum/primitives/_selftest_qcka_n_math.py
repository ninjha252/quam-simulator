"""Self-test for the pure QCKA-N math (``qcka_n_math.py``).

Standalone, no ``WorldState``/``Protocol``/scenario dependency. Proves:

  1. The N-party rate reduces to the closed N=3 ``conference_key_rate`` when all
     pairwise QBERs are equal (the free cross-check that the additive Eq.-25
     ``max_i`` form is consistent with the closed function).
  2. ``max_i`` semantics: the WORST pairwise Bob dominates the rate (a genuine
     N>3 effect the N=3 formula cannot express).
  3. The reuse identity ``conference_key_rate_n(q_abs, q_x) ==
     conference_key_rate(max(q_abs), q_x)`` (h monotonic on [0,0.5]) — what lets
     the closed ``QCKAConferenceKey`` pool compute the N-party rate unmodified.
  4. The Q-BA-measured N=4 substrate point (Q_ABi≈0.037, Q_X≈0.040) yields a real
     positive rate ≈0.53 bits/GHZ.
  5. Group-MAC (reused ``qma_math`` WC ITS-MAC over a command) verifies genuine,
     rejects any tamper / wrong key / wrong OTP.
  6. Confidentiality XOR keystream round-trips; ciphertext ≠ plaintext; a party
     without the keystream cannot recover the plaintext; reuse-too-short refused.
  7. ``serialize_command`` is deterministic and order-independent.

Run:  python3 -m quam.quantum.primitives._selftest_qcka_n_math
"""
from __future__ import annotations

import random

from .qcka_math import conference_key_rate
from .qcka_n_math import (
    conf_multicast_key_bits,
    conf_xor,
    conference_key_rate_n,
    group_mac_tag,
    group_mac_verify,
    serialize_command,
)
from .qma_math import QMA_N_BITS, default_poly


def _key(seed: int):
    rng = random.Random(seed)
    n_bytes = QMA_N_BITS // 8
    poly = default_poly(rng, QMA_N_BITS)
    key_x = bytes(rng.getrandbits(8) for _ in range(n_bytes))
    return rng, poly, key_x


def _otp(rng: random.Random) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(QMA_N_BITS // 8))


def _check_n3_reduction() -> None:
    for q in (0.005, 0.037, 0.08, 0.11, 0.20):
        a = conference_key_rate_n([q, q, q], q)
        b = conference_key_rate(q, q)
        assert abs(a - b) < 1e-12, (q, a, b)
    assert conf_multicast_key_bits() == 128
    print("[1] N=3 reduction: rate_n([q,q,q], q) == conference_key_rate(q, q) OK (key budget 128)")


def _check_max_over_bobs() -> None:
    good = conference_key_rate_n([0.01, 0.01, 0.01], 0.02)
    worst = conference_key_rate_n([0.01, 0.01, 0.15], 0.02)  # one bad pairwise link
    assert worst < good, (worst, good)
    # a single Bob at the zero-rate boundary kills the whole conference key
    assert conference_key_rate_n([0.01, 0.01, 0.5], 0.02) == 0.0
    print(f"[2] max-over-Bobs: worst pairwise dominates ({worst:.3f} < {good:.3f}); "
          f"one dead Bob -> rate 0 OK")


def _check_reuse_identity() -> None:
    # h monotonic on [0,0.5] => max_i h(q_i) == h(max_i q_i); this is what lets the
    # closed N=3 QCKAConferenceKey compute the N-party rate via ghz_qz = max pairwise.
    for qs, qx in (([0.02, 0.09, 0.13], 0.04), ([0.05, 0.05, 0.20], 0.06), ([0.001, 0.30, 0.10], 0.02)):
        assert abs(conference_key_rate_n(qs, qx) - conference_key_rate(max(qs), qx)) < 1e-12
    print("[3] reuse identity: rate_n(q_abs, q_x) == conference_key_rate(max(q_abs), q_x) OK")


def _check_qba_n4_point() -> None:
    r = conference_key_rate_n([0.037, 0.037, 0.037], 0.040)
    assert 0.50 < r < 0.56, r
    print(f"[4] Q-BA-measured N=4 substrate point (Q_ABi=0.037, Q_X=0.040) -> r={r:.3f} "
          f"bits/GHZ (real, positive) OK")


def _check_group_mac() -> None:
    rng, poly, key_x = _key(1)
    otp = _otp(rng)
    cmd = {"cmd_id": 7, "epoch": 3, "target_mg": "mg1", "op": "restore", "restore_frac": 0.4}
    tag = group_mac_tag(cmd, key_x, poly, otp)
    assert group_mac_verify(cmd, tag, key_x, poly, otp), "genuine group-MAC failed"

    # any tamper on the command fails verification (the reject direction)
    tampered = dict(cmd); tampered["restore_frac"] = 0.5
    assert not group_mac_verify(tampered, tag, key_x, poly, otp), "tampered command verified"
    # wrong conference-hash key / wrong OTP both fail
    wrong_key = bytes((b ^ 0xFF) for b in key_x)
    assert not group_mac_verify(cmd, tag, wrong_key, poly, otp), "wrong key verified"
    assert not group_mac_verify(cmd, tag, key_x, poly, _otp(rng)), "wrong OTP verified"
    print("[5] group-MAC: genuine verifies; tamper / wrong key / wrong OTP all REJECTED OK")


def _check_confidentiality() -> None:
    rng = random.Random(9)
    keystream = bytes(rng.getrandbits(8) for _ in range(256))
    cmd = {"cmd_id": 1, "op": "shed", "frac": 0.25}
    plaintext = serialize_command(cmd)
    ct = conf_xor(plaintext, keystream)
    assert ct != plaintext, "ciphertext equals plaintext"
    assert conf_xor(ct, keystream) == plaintext, "decrypt round-trip failed"
    # an eavesdropper WITHOUT the conference key (wrong keystream) cannot recover it
    wrong_ks = bytes(random.Random(10).getrandbits(8) for _ in range(256))
    assert conf_xor(ct, wrong_ks) != plaintext, "recovered plaintext without the key"
    # a too-short keystream is refused (no silent partial encryption / reuse)
    try:
        conf_xor(plaintext, keystream[: len(plaintext) - 1])
        raise AssertionError("short keystream not refused")
    except ValueError:
        pass
    print("[6] confidentiality: XOR keystream round-trips; ct != pt; no key -> no plaintext; "
          "short keystream refused OK")


def _check_serialize_determinism() -> None:
    a = {"cmd_id": 5, "target_mg": "mg2", "op": "restore", "frac": 0.3}
    b = {"frac": 0.3, "op": "restore", "target_mg": "mg2", "cmd_id": 5}  # different insertion order
    assert serialize_command(a) == serialize_command(b), "serialize is order-dependent"
    assert serialize_command(a) == serialize_command(a), "serialize non-deterministic"
    print("[7] serialize_command: deterministic + insertion-order-independent OK")


def main() -> int:
    _check_n3_reduction()
    _check_max_over_bobs()
    _check_reuse_identity()
    _check_qba_n4_point()
    _check_group_mac()
    _check_confidentiality()
    _check_serialize_determinism()
    print("QCKA-N MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
