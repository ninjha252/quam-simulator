"""Single-qubit Kraus channels + Born-weighted trajectory sampling.

QuAM-owned physical noise mechanisms for the SeQUeNCe quantum substrate.

This module is **pure numpy** -- it imports neither SeQUeNCe nor any other QuAM
module, so it unit-tests offline in either interpreter (the analytic
environment and the worker's dedicated venv) and the worker can build a
Kraus set without a SeQUeNCe round-trip.

Physics (single qubit, computational basis |0> = (1,0), |1> = (0,1)):

  * ``amplitude_damping(gamma)`` -- energy relaxation |1> -> |0> w.p. gamma.
  * ``phase_damping(lam)`` -- loss of phase coherence without energy loss.
  * ``bit_flip(p)`` -- X error w.p. p.
  * ``phase_flip(p)`` -- Z error w.p. p.
  * ``depolarizing(p)`` -- rho -> (1-p) rho + p I/2 (the "p = total depolarizing
    probability" convention, split symmetrically across X/Y/Z).

For a single photon carrying a PURE state (which is all the BB84 polarization
path ever stores -- Q1 of the prototype), the density-matrix map
``rho -> sum_k K_k rho K_k^dag`` is unravelled into a Monte-Carlo TRAJECTORY:
sample one Kraus operator ``K_k`` with probability ``p_k = <psi|K_k^dag K_k|psi>``,
apply it, renormalise. Over many photons the ensemble reproduces the density
matrix exactly (proven in the prototype to <=1.94 sigma over 20 cells, with a
deliberately-wrong uniform sampler failing the same test at 0.199).

SeQUeNCe's ``polarization`` encoding uses this exact Z basis and
X = {(1,1)/sqrt2, (-1,1)/sqrt2}, so a Kraus operator applies as a plain 2x2
matrix-vector product on the photon's ``FreeQuantumState.state`` ket.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence

import numpy as np

# -- Pauli basis -------------------------------------------------------------
I2 = np.eye(2, dtype=complex)
X = np.array([[0, 1], [1, 0]], dtype=complex)
Y = np.array([[0, -1j], [1j, 0]], dtype=complex)
Z = np.array([[1, 0], [0, -1]], dtype=complex)


# -- mechanism Kraus sets ----------------------------------------------------
def amplitude_damping(gamma: float) -> List[np.ndarray]:
    """Amplitude damping (energy relaxation) with damping probability ``gamma``."""
    g = float(gamma)
    return [np.array([[1, 0], [0, np.sqrt(1 - g)]], dtype=complex),
            np.array([[0, np.sqrt(g)], [0, 0]], dtype=complex)]


def phase_damping(lam: float) -> List[np.ndarray]:
    """Phase damping (dephasing without energy loss) with strength ``lam``."""
    l = float(lam)
    return [np.array([[1, 0], [0, np.sqrt(1 - l)]], dtype=complex),
            np.array([[0, 0], [0, np.sqrt(l)]], dtype=complex)]


def bit_flip(p: float) -> List[np.ndarray]:
    """Bit-flip (Pauli-X) error with probability ``p``."""
    p = float(p)
    return [np.sqrt(1 - p) * I2, np.sqrt(p) * X]


def phase_flip(p: float) -> List[np.ndarray]:
    """Phase-flip (Pauli-Z) error with probability ``p``."""
    p = float(p)
    return [np.sqrt(1 - p) * I2, np.sqrt(p) * Z]


def depolarizing(p: float) -> List[np.ndarray]:
    """Depolarizing channel, rho -> (1-p) rho + p I/2 (``p`` = total probability)."""
    p = float(p)
    return [np.sqrt(1 - 3 * p / 4) * I2,
            np.sqrt(p / 4) * X, np.sqrt(p / 4) * Y, np.sqrt(p / 4) * Z]


MECHANISMS = {
    "amplitude_damping": amplitude_damping,
    "phase_damping": phase_damping,
    "bit_flip": bit_flip,
    "phase_flip": phase_flip,
    "depolarizing": depolarizing,
}

# The composition order is part of the determinism contract: mechanisms compose
# in THIS fixed order, never the config dict's insertion order, so a scenario
# cannot silently reorder the physics by rearranging its noise dict.
MECHANISM_ORDER = ("amplitude_damping", "phase_damping",
                   "bit_flip", "phase_flip", "depolarizing")


# -- composition + validation ------------------------------------------------
def compose_kraus(sets: Sequence[Sequence[np.ndarray]]) -> List[np.ndarray]:
    """Serial composition of independent channels.

    Applying channel A then channel B to rho gives
    ``sum_{a,b} (K_b K_a) rho (K_b K_a)^dag``; the composed Kraus set is
    therefore ``{K_b K_a}`` over every pair. ``sets`` is applied left-to-right
    (``sets[0]`` first).
    """
    out: List[np.ndarray] = [I2]
    for ks in sets:
        out = [k2 @ k1 for k2 in ks for k1 in out]
    return out


def build_kraus(params: Dict[str, float]) -> Optional[List[np.ndarray]]:
    """Assemble a composed Kraus set from ``{mechanism: strength}``.

    Mechanisms are applied in ``MECHANISM_ORDER``; zero/absent strengths are
    dropped. Returns ``None`` when no mechanism is active (the caller must then
    leave the qubit untouched, so an empty model is a genuine no-op).
    """
    sets: List[List[np.ndarray]] = []
    for name in MECHANISM_ORDER:
        v = float(params.get(name, 0.0) or 0.0)
        if v > 0.0:
            sets.append(MECHANISMS[name](v))
    if not sets:
        return None
    return compose_kraus(sets)


def check_completeness(kraus: Sequence[np.ndarray], tol: float = 1e-12):
    """Return ``(max_abs_deviation, is_cptp)`` for ``sum_k K_k^dag K_k == I``.

    A trace-preserving (CPTP) Kraus set satisfies the completeness relation
    exactly; a non-CPTP set would silently violate probability conservation, so
    every assembled set is checked at construction time.
    """
    s = sum(k.conj().T @ k for k in kraus)
    return float(np.max(np.abs(s - I2))), bool(np.allclose(s, I2, atol=tol))


def apply_density(kraus: Sequence[np.ndarray], rho: np.ndarray) -> np.ndarray:
    """Exact density-matrix evolution ``rho -> sum_k K_k rho K_k^dag``.

    Reference used by the self-test to validate the trajectory ensemble.
    """
    return sum(k @ rho @ k.conj().T for k in kraus)


def sample_trajectory(kraus: Sequence[np.ndarray], psi, u: float) -> np.ndarray:
    """Born-weighted trajectory step: sample ONE Kraus operator, return the
    normalised post-measurement pure state.

    ``u`` is a single uniform[0,1) draw. ``p_k = <psi|K_k^dag K_k|psi>`` and the
    chosen post-state is ``K_k|psi> / sqrt(p_k)``. Exactly one draw is consumed,
    so the draw count never depends on which operator is selected (the
    determinism-contract requirement).
    """
    psi = np.asarray(psi, dtype=complex).reshape(2)
    probs: List[float] = []
    outs: List[np.ndarray] = []
    for k in kraus:
        v = k @ psi
        probs.append(float(np.real(np.vdot(v, v))))
        outs.append(v)
    total = sum(probs)
    # `total` is 1 up to float drift for a CPTP set (guaranteed by
    # check_completeness at construction); dividing by it corrects only that
    # drift, never masks a non-CPTP set.
    acc = 0.0
    for p, v in zip(probs, outs):
        acc += p / total
        if u < acc:
            return v / np.linalg.norm(v)
    v = outs[-1]                       # u fell in the last bin through rounding
    return v / np.linalg.norm(v)
