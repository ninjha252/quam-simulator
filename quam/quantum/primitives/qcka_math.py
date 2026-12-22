"""Pure math for QCKA (Quantum Conference Key Agreement, N=3 scoped).

The
real, cited N-party GHZ-based conference-key rate (Murta, Grasselli,
Kampermann, Bruss, "Quantum Conference Key Agreement: A Review," arXiv:
2003.10186, Eq. 25; identical to Pickston et al., "Conference key agreement
in a quantum network," npj Quantum Information 9, 82 (2023) = arXiv:
2207.01643's ``AKR = 1 - H(QBER) - H(Q_X)``):

    r_inf = 1 - h(Q_X) - max_i h(Q_ABi)

where ``h`` is the binary Shannon entropy, ``Q_ABi = (1 - <Z_A Z_Bi>) / 2``
is the pairwise Z-basis QBER between reference party Alice and Bob_i, and
``Q_X = (1 - <X^N>) / 2`` is the N-party X-basis stabilizer error (GHZ
parity error). For N=3 there is exactly one Bob, so ``max_i h(Q_ABi))``
reduces to ``h(Q_Z)`` with ``Q_Z = Q_AB1``.

**Does this transfer to a FUSION-generated GHZ state (this project's own
generation method — 2 independent Barrett-Kok pairs + a hub-local CNOT+
measure fusion circuit, NOT simultaneous distribution)? YES, and this is
rigorously argued, not silently assumed**:
the rate formula and sifting procedure are functions of the FINAL tripartite
state's Z-/X-basis error rates ONLY — they contain no term referencing how
the GHZ state was produced. The prototype
 verified the fusion
method produces a genuine GHZ state via EXACTLY the two measurements this
formula consumes (perfect Z-basis 3-way correlation, 40/40 trials; deterministic
X-basis parity, 40/40 trials) — so the math transfers, PROVIDED the rate is
computed from the fused state's OWN measured error rates, not a directly-
distributed state's.

**What IS project-specific and must be flagged (mirroring ``kak_math.py``'s
``QBER_eff`` precedent):** the mapping from fusion fidelity to (Q_Z, Q_X).
No fetched QCKA paper covers the fusion-generation case (they all assume
simultaneous distribution). :func:`ghz_fidelity_to_errors` is THIS PROJECT'S
OWN Werner-depolarizing approximation, analogous to ``analytic.py``'s
``fidelity_to_qber`` (``q = 3/4*(1-F)``) already reused for BBM92
 — NOT from the QCKA literature. The
PREFERRED, fully-grounded path is computing Q_Z/Q_X directly from the real
fused state's own measured Z-/X-basis statistics (see ``qcka.py``); this
analytic closed form exists only for the non-SeQUeNCe / no-substrate path.

Deliberately pure (no ``WorldState``/``Protocol`` import) — independently
unit-testable, mirroring ``qds_math.py``/``kak_math.py``/``qss_math.py``/
``qstt_math.py``'s pure-math-vs-glue split.
"""
from __future__ import annotations

import math

# The GHZ parity-error threshold above which r_inf hits zero for the N=3
# case (Q_Z == Q_X == q): solving 1 - 2*h(q) = 0 numerically gives
# q ~= 0.1100 (binary Shannon entropy h(0.11) ~= 0.5). Cited as a REFERENCE
# constant for self-test sanity checks only
# (Test 1) -- not used by the rate formula itself, which needs no threshold
# lookup (h() is computed directly).
_APPROX_ZERO_RATE_QBER = 0.1100


def binary_entropy(x: float) -> float:
    """Binary Shannon entropy h(x) = -x*log2(x) - (1-x)*log2(1-x).

    Standard definition (used throughout the QKD/QCKA rate literature, e.g.
    Murta et al. Eq. 25). ``h(0) = h(1) = 0`` by the standard continuity
    convention (avoids log(0)); clamped to ``[0, 1]`` defensively (a
    genuinely out-of-range input indicates a caller bug, not a physical QBER,
    but clamping avoids a domain error propagating into a NaN rate).
    """
    p = max(0.0, min(1.0, float(x)))
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1.0 - p) * math.log2(1.0 - p)


def conference_key_rate(q_z: float, q_x: float) -> float:
    """N=3 asymptotic conference-key rate: ``r = 1 - h(q_x) - h(q_z)``.

    Literature (cited, not invented): Murta et al., arXiv:2003.10186, Eq. 25,
    ``r_inf = 1 - h(Q_X) - max_i h(Q_ABi)``, specialized to N=3 (exactly one
    Bob, so ``max_i`` is vacuous and ``Q_ABi -> q_z``). Clamped at 0 (a
    negative "rate" is not physical -- no usable key, matching how
    ``kak_math``/``analytic.fidelity_to_qber``-derived rates are floored
    throughout this project).
    """
    return max(0.0, 1.0 - binary_entropy(q_x) - binary_entropy(q_z))


def ghz_fidelity_to_errors(f_ghz: float) -> tuple:
    """PROJECT-SPECIFIC approximation (NOT from the QCKA literature): map a
    fused GHZ state's fidelity to (Q_Z, Q_X) via a Werner-depolarizing model.

    Flagged verbatim, mirroring ``kak_math.QBER_eff``'s precedent: this is
    THIS PROJECT'S OWN chosen approximation for a fusion-generated GHZ state,
    not a literature-derived formula (no fetched QCKA paper covers the
    fusion-generation case. Uses the SAME
    ``q = 3/4*(1-F)`` Werner-depolarizing relation ``analytic.py``'s
    ``fidelity_to_qber`` already applies for BBM92, extended
    (approximately, not re-derived from a genuine N=3 Werner-state density
    matrix) to both the Z- and X-basis error of a GHZ state. **Prefer
    measuring Q_Z/Q_X directly from the real fused state's own Z-/X-basis
    statistics when a real substrate is available** (``qcka.py``); this
    closed form exists only for the non-substrate analytic path.
    """
    f = max(0.0, min(1.0, float(f_ghz)))
    q = 0.75 * (1.0 - f)
    return (q, q)


__all__ = [
    "binary_entropy",
    "conference_key_rate",
    "ghz_fidelity_to_errors",
]
