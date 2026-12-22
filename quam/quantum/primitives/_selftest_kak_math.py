"""Self-test for the pure KAK three-stage math (``kak_math.py``).

Standalone, no ``WorldState``/``Protocol``/scenario dependency. Proves:

  1. ``compute_effective_qber`` matches the closed-form ``1-(1-q)**3`` at a
     handful of reference points, including the fixed point that DEFINES
     ``MAX_SINGLE_PASS_QBER`` (solves ``1-(1-q)**3 = 0.11``, v2's existing
     11% BB84-abort convention).
  2. ``is_channel_compatible`` gates correctly on BOTH axes (noise model AND
     QBER) independently.
  3. ``compute_transmission_cost`` returns the structural zero-key-bits
     result (KAK's whole point) regardless of message size.
  4. ``estimate_fallback_key_bits`` matches v1's exact accounting
     (256 + 64 + 8*size_bytes).
  5. Determinism: pure functions, no RNG — same inputs always give bit-
     identical outputs (a trivial but real check for a primitives module).

Run:  python3 -m quam.quantum.primitives._selftest_kak_math
"""
from __future__ import annotations

from .kak_math import (
    COMPATIBLE_NOISE_MODELS,
    KAK_EXTRA_LATENCY_FACTOR,
    MAX_SINGLE_PASS_QBER,
    compute_effective_qber,
    compute_transmission_cost,
    estimate_fallback_key_bits,
    is_channel_compatible,
)


def _check_effective_qber() -> None:
    assert abs(compute_effective_qber(0.0) - 0.0) < 1e-12
    q = 0.02
    expected = 1.0 - (1.0 - q) ** 3
    got = compute_effective_qber(q)
    assert abs(got - expected) < 1e-12, f"expected {expected}, got {got}"
    # The 3.8% threshold is defined as (approximately) the fixed point of
    # 1-(1-q)**3 = 0.11 -- verify that relationship holds at MAX_SINGLE_PASS_QBER.
    q_eff_at_threshold = compute_effective_qber(MAX_SINGLE_PASS_QBER)
    assert abs(q_eff_at_threshold - 0.11) < 0.002, (
        f"MAX_SINGLE_PASS_QBER={MAX_SINGLE_PASS_QBER} should map close to the "
        f"11% BB84-abort convention via 1-(1-q)^3, got {q_eff_at_threshold}"
    )
    # Clamping: out-of-range inputs stay in [0, 0.5].
    assert compute_effective_qber(-1.0) >= 0.0
    assert compute_effective_qber(2.0) <= 0.5
    print(f"[1] compute_effective_qber: q=0.02 -> {got:.6f} (matches closed form); "
          f"MAX_SINGLE_PASS_QBER={MAX_SINGLE_PASS_QBER} -> q_eff={q_eff_at_threshold:.4f} "
          f"~= 0.11 OK")


def _check_channel_compatible() -> None:
    # Both axes pass.
    ok, reason = is_channel_compatible(0.01, "depolarizing")
    assert ok and reason == "compatible", (ok, reason)
    # QBER too high, noise model fine.
    ok, reason = is_channel_compatible(0.05, "depolarizing")
    assert not ok and reason.startswith("qber_too_high"), (ok, reason)
    # QBER fine, noise model not in the compatible set.
    ok, reason = is_channel_compatible(0.01, "amplitude_damping")
    assert not ok and reason.startswith("noise_model_incompatible"), (ok, reason)
    # Exactly at the threshold is still compatible (<=, not <).
    ok, _ = is_channel_compatible(MAX_SINGLE_PASS_QBER, "generic")
    assert ok
    # Every advertised-compatible model actually passes at low QBER.
    for nm in COMPATIBLE_NOISE_MODELS:
        ok, _ = is_channel_compatible(0.005, nm)
        assert ok, f"{nm} should be compatible at low QBER"
    print(f"[2] is_channel_compatible: noise-model AND QBER axes gate independently; "
          f"compatible set={COMPATIBLE_NOISE_MODELS} OK")


def _check_transmission_cost() -> None:
    for mb in (0, 8, 256, 4096):
        cost = compute_transmission_cost(mb)
        assert cost["key_bits_consumed"] == 0, "KAK must report structural zero key bits"
        assert cost["channel_passes"] == 3
        assert cost["total_qubits"] == mb * 3
        assert cost["extra_latency_factor"] == KAK_EXTRA_LATENCY_FACTOR == 3.0
    print("[3] compute_transmission_cost: key_bits_consumed==0 (structural) at all "
          "message sizes; extra_latency_factor==3.0 OK")


def _check_fallback_key_bits() -> None:
    for size_bytes, expected in ((0, 320), (32, 320 + 256), (240, 320 + 1920)):
        got = estimate_fallback_key_bits(size_bytes)
        assert got == expected, f"size_bytes={size_bytes}: expected {expected}, got {got}"
    print("[4] estimate_fallback_key_bits: 256(auth) + 64(nonce) + 8*size_bytes matches "
          "v1's accounting exactly OK")


def _check_determinism() -> None:
    a = [compute_effective_qber(q) for q in (0.0, 0.01, 0.02, 0.038, 0.1)]
    b = [compute_effective_qber(q) for q in (0.0, 0.01, 0.02, 0.038, 0.1)]
    assert a == b, "pure function must be bit-identical across calls"
    c1 = compute_transmission_cost(128)
    c2 = compute_transmission_cost(128)
    assert c1 == c2
    print("[5] determinism: pure functions give bit-identical repeated outputs OK")


def main() -> int:
    _check_effective_qber()
    _check_channel_compatible()
    _check_transmission_cost()
    _check_fallback_key_bits()
    _check_determinism()
    print("KAK_MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
