"""Self-test for the pure N=3 QCKA rate math (``qcka_math.py``).

Standalone, no ``WorldState``/``Protocol``/scenario dependency. Proves the
literature-cited rate formula is correctly implemented (reference points
computed independently, not copied from the module under test) and that the
project-specific fused-GHZ-fidelity approximation behaves sanely at the two
mandated fidelity points:

  1. ``conference_key_rate`` reference points: ideal GHZ (0,0) -> rate 1.0;
     symmetric errors ``r(q,q) == 1 - 2*h(q)``; negative "rate" clamps to 0.
  2. ``binary_entropy`` reference points (h(0)=h(1)=0, h(0.5)=1.0, symmetry).
  3. The zero-rate crossover is near q~=0.11 (both Z/X errors equal) --
     consistent with the well-known ~11% QBER threshold for this rate shape.
  4. ``ghz_fidelity_to_errors`` is monotone in fidelity, and the two mandated
     SeQUeNCe memory-fidelity points give the expected qualitative rate
     behavior: SeQUeNCe's bare 0.85 default -> structurally F_GHZ~=0.686 ->
     rate EXACTLY 0 (the fused GHZ is "dead"); this project's mandated 0.98
     -> F_GHZ~=0.91 -> a real, nonzero rate (~0.28 bits/GHZ).

Run:  python3 -m quam.quantum.primitives._selftest_qcka_math
"""
from __future__ import annotations

import math

from .qcka_math import binary_entropy, conference_key_rate, ghz_fidelity_to_errors


def _check_binary_entropy_reference_points() -> None:
    assert binary_entropy(0.0) == 0.0
    assert binary_entropy(1.0) == 0.0
    assert abs(binary_entropy(0.5) - 1.0) < 1e-12, f"h(0.5) should be exactly 1.0, got {binary_entropy(0.5)}"
    # Symmetry: h(p) == h(1-p).
    for p in (0.1, 0.2, 0.3, 0.4):
        assert abs(binary_entropy(p) - binary_entropy(1.0 - p)) < 1e-12
    # Independently computed reference (not copy-pasted from the module):
    # h(0.11) = -0.11*log2(0.11) - 0.89*log2(0.89).
    ref = -0.11 * math.log2(0.11) - 0.89 * math.log2(0.89)
    assert abs(binary_entropy(0.11) - ref) < 1e-12
    print(f"[1] binary_entropy reference points: h(0)=h(1)=0, h(0.5)=1.0 exactly, "
          f"symmetry h(p)=h(1-p), independently-computed h(0.11)={ref:.6f} match OK")


def _check_conference_key_rate_reference_points() -> None:
    # Ideal GHZ: zero errors -> rate exactly 1.0 bit/GHZ.
    assert conference_key_rate(0.0, 0.0) == 1.0

    # Symmetric errors: r(q,q) == 1 - 2*h(q), independently computed.
    for q in (0.01, 0.05, 0.10, 0.15):
        expected = max(0.0, 1.0 - 2.0 * binary_entropy(q))
        got = conference_key_rate(q, q)
        assert abs(got - expected) < 1e-12, f"r({q},{q})={got} != expected {expected}"

    # Large errors -> clamped at 0, never negative.
    assert conference_key_rate(0.4, 0.4) == 0.0
    assert conference_key_rate(0.5, 0.5) == 0.0

    print("[2] conference_key_rate reference points: r(0,0)=1.0 (ideal GHZ), "
          "r(q,q)==1-2h(q) for q in {0.01,0.05,0.10,0.15}, large errors clamp to 0.0 (never negative) OK")


def _check_zero_rate_crossover() -> None:
    # The symmetric zero-rate crossover is near q ~= 0.11 (1 - 2h(q) == 0).
    just_below = conference_key_rate(0.109, 0.109)
    just_above = conference_key_rate(0.111, 0.111)
    assert just_below > 0.0, f"expected a small positive rate just below the crossover, got {just_below}"
    assert just_above == 0.0, f"expected exactly zero (clamped) just above the crossover, got {just_above}"
    print(f"[3] zero-rate crossover near q~=0.11 (the well-known ~11% QBER threshold for this rate "
          f"shape): r(0.109,0.109)={just_below:.6f}>0, r(0.111,0.111)={just_above}==0 OK")


def _check_ghz_fidelity_to_errors_monotone_and_mandated_points() -> None:
    # Monotone: higher fidelity -> lower error, for a range of fidelities.
    fidelities = [0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 1.0]
    errs = [ghz_fidelity_to_errors(f)[0] for f in fidelities]
    for i in range(len(errs) - 1):
        assert errs[i] >= errs[i + 1], f"not monotone: F={fidelities[i]}->{errs[i]}, F={fidelities[i+1]}->{errs[i+1]}"
    assert ghz_fidelity_to_errors(1.0) == (0.0, 0.0)

    # SeQUeNCe's BARE default (mem_fidelity=0.85): two elementary pairs at
    # ~0.85 fidelity + a degradation=0.95 hub-local fusion CNOT give
    # F_GHZ ~= 0.85^2 * 0.95 ~= 0.686 (the SAME f1*f2*degradation algebra
    # EntanglementSwappingA_Circuit.updated_fidelity uses for swaps,
    # see the swap link) -- the fused GHZ is structurally DEAD
    # (rate exactly 0) at this fidelity, mirroring the critical
    # finding for the swap link. This is why the GHZ build MUST reuse
    # the mandated mem_fidelity=0.98, not SeQUeNCe's bare default.
    f_bare_default = 0.85 ** 2 * 0.95
    q_z_bare, q_x_bare = ghz_fidelity_to_errors(f_bare_default)
    rate_bare = conference_key_rate(q_z_bare, q_x_bare)
    assert rate_bare == 0.0, (
        f"expected the fused GHZ to be structurally DEAD (rate=0) at SeQUeNCe's bare "
        f"mem_fidelity=0.85 (F_GHZ~={f_bare_default:.4f}), got rate={rate_bare}"
    )

    # This project's MANDATED mem_fidelity=0.98: F_GHZ ~= 0.98^2 * 0.95 ~= 0.912
    # -- a real, nonzero conference key rate.
    f_mandated = 0.98 ** 2 * 0.95
    q_z_mandated, q_x_mandated = ghz_fidelity_to_errors(f_mandated)
    rate_mandated = conference_key_rate(q_z_mandated, q_x_mandated)
    assert rate_mandated > 0.20, (
        f"expected a real, comfortably-nonzero rate at the mandated mem_fidelity=0.98 "
        f"(F_GHZ~={f_mandated:.4f}), got rate={rate_mandated} (expected ~0.28)"
    )
    print(f"[4] ghz_fidelity_to_errors monotone in F; SeQUeNCe's bare mem_fidelity=0.85 "
          f"(F_GHZ~={f_bare_default:.4f}) -> rate EXACTLY 0 (structurally dead, matches the "
          f"swap-link finding); this project's mandated mem_fidelity=0.98 (F_GHZ~={f_mandated:.4f}) "
          f"-> rate={rate_mandated:.4f}>0.20 (real, nonzero) OK")


def main() -> int:
    _check_binary_entropy_reference_points()
    _check_conference_key_rate_reference_points()
    _check_zero_rate_crossover()
    _check_ghz_fidelity_to_errors_monotone_and_mandated_points()
    print("QCKA MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
