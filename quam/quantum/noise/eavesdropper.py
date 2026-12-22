"""In-flight eavesdroppers for the SeQUeNCe quantum substrate.

The intercept-resend man-in-the-middle whose QBER **emerges** from the physics:
Eve measures each intercepted photon in a randomly chosen basis and
resends the post-measurement state. On this substrate that is one
``Photon.measure()`` call -- ``FreeQuantumState.measure`` projects the photon onto
the chosen basis vector and LEAVES it there, exactly the collapsed state a
resend-Eve puts back on the fibre. Nothing sets the QBER; it comes out of the
measurement statistics: BB84 -> ~25%, six-state -> ~1/3 (both measured on the live
worker).

**SeQUeNCe is never modified.** This is a QuAM-owned object plugged into
:class:`~quam.quantum.noise.noisy_channel.NoisyQuantumChannel`'s ``eavesdropper``
slot; the channel calls ``eve.intercept(qubit, generator)`` on each in-flight
polarization photon (after the loss gate). Imports SeQUeNCe, so it lives with
``noisy_channel`` -- the worker venv only.

Determinism / RNG contract: every draw is from the passed-in
generator (the sender node's seeded stream after ``_patch_rng_ownership``). At
``probability == 1.0`` (the default headline case) exactly TWO draws per photon
(basis choice, measurement); at ``probability < 1.0`` one extra decision draw per
photon. Same-seed runs are bit-identical either way (the draw pattern is fully
determined by the seed); different seeds differ.

Conjugate-basis defect (the ONE subtlety, MANDATORY for a complex Y basis, prototype
 / pm_protocol.MultiBasisBeamSplitter): stock
``kernel/quantum_utils.measure_state_with_cache`` builds the projector as
``outer(u.conj(), u)``, i.e. it projects onto ``u*`` not ``u``, while
``FreeQuantumState.measure`` then sets the resent state to the basis vector AS
PASSED. For the real Z/X bases ``u* == u`` so both are invisible; for the complex
Y basis they PULL APART -- a naive Eve either gets the wrong outcome probabilities
(raw basis) or resends the conjugate eigenstate (conjugated basis), and six-state
QBER lands at ~0.45 instead of 1/3 (measured). The faithful fix, applied entirely
QuAM-side: MEASURE with the conjugated basis (so the ``outer(u.conj(), u)``
projector lands on the intended vector and the outcome statistics are correct),
then OVERWRITE the photon's ket with the TRUE post-measurement eigenstate. For the
real bases the conjugation is a no-op, so BB84's numbers are unchanged.
"""
from __future__ import annotations

import math
from typing import List, Optional, Sequence, Tuple

from sequence.components.photon import Photon
from sequence.utils.encoding import polarization

Vec = Tuple[complex, complex]
Basis = Tuple[Vec, Vec]


def _conj_basis(basis: Sequence[Sequence[complex]]) -> Basis:
    return tuple(tuple(complex(c).conjugate() for c in vec) for vec in basis)  # type: ignore[return-value]


def six_state_bases() -> List[Basis]:
    """The three mutually-unbiased bases (Z, X, Y) of the six-state protocol,
    matching :func:`quam.quantum.sequence_worker.pm_protocol.six_state_spec`."""
    r = math.sqrt(0.5)
    z: Basis = ((1 + 0j, 0j), (0j, 1 + 0j))
    x: Basis = ((r + 0j, r + 0j), (-r + 0j, r + 0j))
    y: Basis = ((r + 0j, complex(0, r)), (r + 0j, complex(0, -r)))
    return [z, x, y]


def resolve_bases(spec) -> List[Basis]:
    """Resolve an ``eavesdropper`` perturbation's ``bases`` field to basis vectors.

    ``None`` / ``"bb84"`` -> the two stock BB84 polarization bases (verbatim from
    SeQUeNCe); ``"six_state"`` -> the three MUBs; otherwise an explicit list of
    ``[[v00, v01], [v10, v11], ...]`` 2-vector pairs.
    """
    if spec is None or spec == "bb84":
        return [tuple(tuple(complex(c) for c in vec) for vec in b)  # type: ignore[misc]
                for b in polarization["bases"]]
    if spec == "six_state":
        return six_state_bases()
    return [tuple(tuple(complex(c) for c in vec) for vec in b) for b in spec]  # type: ignore[misc]


class InterceptResendEve:
    """Intercept-resend MITM whose QBER emerges from the measurement physics."""

    __slots__ = ("probability", "true_bases", "meas_bases",
                 "n_seen", "n_intercepted", "basis_counts")

    def __init__(self, probability: float = 1.0,
                 bases: Optional[Sequence[Basis]] = None) -> None:
        self.probability = float(probability)
        resolved = ([tuple(tuple(complex(c) for c in vec) for vec in b) for b in bases]
                    if bases is not None else resolve_bases("bb84"))
        # Store the TRUE post-measurement eigenstates and the CONJUGATED bases used
        # for the projective measurement (see the conjugate-basis-defect note).
        self.true_bases: List[Basis] = [tuple(b) for b in resolved]  # type: ignore[misc]
        self.meas_bases: List[Basis] = [_conj_basis(b) for b in resolved]
        self.n_seen = 0
        self.n_intercepted = 0
        self.basis_counts = [0] * len(self.true_bases)

    def intercept(self, qubit, gen) -> None:
        self.n_seen += 1
        # DRAW 0 (only when probability < 1.0) -- interception decision.
        if self.probability < 1.0 and gen.random() >= self.probability:
            return
        nb = len(self.true_bases)
        # DRAW 1 -- Eve's basis choice.
        b = min(int(gen.random() * nb), nb - 1)
        self.basis_counts[b] += 1
        # DRAW 2 -- the projective measurement (also collapses the photon). Measure
        # with the conjugated basis so the outcome statistics are correct under the
        # measure_state_with_cache conjugate projector.
        res = Photon.measure(self.meas_bases[b], qubit, gen)
        # Resend the TRUE post-measurement eigenstate (defeats the defect on the
        # resend path; a no-op for the real Z/X bases). ``qubit.quantum_state`` is
        # the photon's FreeQuantumState; overwrite its ket in place.
        v = self.true_bases[b][res]
        qubit.quantum_state.state = (complex(v[0]), complex(v[1]))
        self.n_intercepted += 1


__all__ = ["InterceptResendEve", "six_state_bases", "resolve_bases"]
