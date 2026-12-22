"""Finite-key error estimation: the QBER stops being a simulator oracle (E2).

WHY THIS MODULE EXISTS
----------------------
Both stock SeQUeNCe (``sequence/qkd/BB84.py:398``) and QuAM's own executable
prepare-and-measure engine (``pm_protocol.py``) originally computed the QBER by
XOR-ing Alice's and Bob's COMPLETE keys::

    key_diff = self.key ^ self.another.key       # <-- the oracle
    error_rates.append(popcount(key_diff) / key_length)

That is a simulator oracle, not a protocol step. Real Alice and Bob cannot
compare their whole key: if they could, they would not need the key. Every QBER
this project reported was therefore a number the protocol itself could never
have learned, and every security claim stated in QBER inherited that defect.

WHAT A REAL PROTOCOL DOES
-------------------------
Alice and Bob publicly agree on a random subset of the sifted bits, publicly
compare ONLY those, and throw them away (they are now public). The observed
error rate on that sacrificed sample is an ESTIMATE of the error rate on the
bits they kept. Because it is a finite sample, the true rate on the retained
bits can be higher than what was observed, so the protocol must use a
statistical UPPER BOUND, and then pay for the sampling in the key length.

This module supplies exactly those three pieces, as pure math with no SeQUeNCe
dependency (so it always runs, venv or not):

  1. :func:`sample_indices`      -- the public random subset choice
  2. :func:`observed_error_rate` -- comparison on the SACRIFICED bits ONLY
  3. :func:`qber_upper_bound`    -- Serfling finite-sampling confidence bound
  4. :func:`finite_key_length`   -- composable secret length after the penalty

THE HONEST LINE THIS MODULE DRAWS
---------------------------------
Reading both parties' bits at the SACRIFICED indices is legitimate: that is a
public comparison the real protocol performs. Reading either party's bits at
the RETAINED indices is the oracle. Every function here takes the sacrificed
indices explicitly and never sees the retained bits -- see
``_selftest_finite_key.py``, which enforces that structurally.

CITATIONS
---------
* Serfling, R. J. "Probability inequalities for the sum in sampling without
  replacement." Annals of Statistics 2(1):39-48, 1974. -- the without-
  replacement tail bound used by :func:`qber_upper_bound`. Sacrificing a subset
  IS sampling without replacement from the sifted block, so Serfling (not
  Hoeffding) is the correct inequality; Hoeffding would be used if the sample
  were drawn with replacement, and is looser here.
* Renner, R. "Security of Quantum Key Distribution." PhD thesis, ETH Zurich,
  2005. -- the leftover hash lemma / privacy-amplification term.
* Tomamichel, M., Lim, C. C. W., Gisin, N., Renner, R. "Tight finite-key
  analysis for quantum cryptography." Nature Communications 3:634, 2012. --
  the composable finite-key length this module's formula follows.
* Shor, P. W., Preskill, J. "Simple proof of security of the BB84 quantum key
  distribution protocol." PRL 85:441, 2000. -- the asymptotic limit this
  formula must (and does, see the self-test) reduce to.

PROJECT-OWN CONSTANTS
---------------------
``DEFAULT_SACRIFICE_FRACTION`` and ``DEFAULT_EPSILON`` are QuAM defaults, not
values taken from any paper; they are flagged as such at their definitions.
``DEFAULT_F_EC = 1.16`` IS a cited literature value (see its definition).
"""

from __future__ import annotations

import math
import random
from typing import Dict, List, Optional, Sequence, Tuple

__all__ = [
    "DEFAULT_SACRIFICE_FRACTION", "DEFAULT_EPSILON", "DEFAULT_F_EC",
    "binary_entropy", "sample_indices", "observed_error_rate",
    "qber_upper_bound", "finite_key_length", "finite_key_estimate",
    "FiniteKeyResult",
]

# --- constants -------------------------------------------------------------

#: Fraction of the sifted block sacrificed for error estimation.
#: PROJECT-OWN (not a literature value). 0.5 is the classic BB84 presentation
#: choice (Bennett-Brassard 1984 sacrifice "half the remaining bits"), but real
#: implementations use far less because the sacrifice is pure key loss. 0.1
#: keeps the statistical penalty small while leaving a usable sample at the
#: block sizes this simulator runs (key_length ~ 128-512).
DEFAULT_SACRIFICE_FRACTION = 0.1

#: Failure probability of the error-estimation confidence bound.
#: PROJECT-OWN choice of a standard security-parameter magnitude; 1e-10 is the
#: order used throughout the finite-key literature for eps_sec/eps_cor.
DEFAULT_EPSILON = 1e-10

#: Error-correction inefficiency factor f_EC: real reconciliation leaks
#: f_EC * h(Q) bits per sifted bit rather than the Shannon limit h(Q).
#: CITED: 1.16 is the standard value used for practical Cascade/LDPC
#: reconciliation throughout the QKD literature (e.g. Lim et al., PRA 89:022307
#: (2014) and the finite-key analyses that follow it). f_EC = 1.0 recovers the
#: Shannon limit and hence the Shor-Preskill asymptote.
DEFAULT_F_EC = 1.16


class FiniteKeyResult:
    """The outcome of one real (non-oracle) error-estimation round."""

    __slots__ = ("n_sifted", "n_sacrificed", "n_retained", "errors_observed",
                 "qber_observed", "qber_upper", "secret_bits",
                 "secret_fraction", "leak_ec")

    def __init__(self, n_sifted: int, n_sacrificed: int, n_retained: int,
                 errors_observed: int, qber_observed: float, qber_upper: float,
                 secret_bits: float, secret_fraction: float, leak_ec: float) -> None:
        self.n_sifted = n_sifted
        self.n_sacrificed = n_sacrificed
        self.n_retained = n_retained
        self.errors_observed = errors_observed
        self.qber_observed = qber_observed
        self.qber_upper = qber_upper
        self.secret_bits = secret_bits
        self.secret_fraction = secret_fraction
        self.leak_ec = leak_ec

    def as_dict(self) -> Dict[str, float]:
        return {k: getattr(self, k) for k in self.__slots__}

    def __repr__(self) -> str:  # pragma: no cover - diagnostic only
        return (f"FiniteKeyResult(n_sifted={self.n_sifted}, "
                f"m={self.n_sacrificed}, n={self.n_retained}, "
                f"Qobs={self.qber_observed:.6f}, Qub={self.qber_upper:.6f}, "
                f"ell={self.secret_bits:.2f})")


# --- math ------------------------------------------------------------------

def binary_entropy(p: float) -> float:
    """Binary Shannon entropy h(p), in bits. h(0)=h(1)=0."""
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1.0 - p) * math.log2(1.0 - p)


def sample_indices(n_sifted: int, n_sacrificed: int,
                   rng: random.Random) -> List[int]:
    """Publicly choose which sifted positions to sacrifice.

    This is a PUBLIC choice in the real protocol (Alice announces it), so
    drawing it from a plain RNG is faithful, not a shortcut. Returned sorted
    for deterministic downstream iteration.
    """
    if n_sacrificed < 0 or n_sifted < 0:
        raise ValueError("sizes must be non-negative")
    if n_sacrificed > n_sifted:
        raise ValueError(f"cannot sacrifice {n_sacrificed} of {n_sifted} bits")
    if n_sacrificed == 0:
        return []
    return sorted(rng.sample(range(n_sifted), n_sacrificed))


def observed_error_rate(alice_bits: Sequence[int], bob_bits: Sequence[int],
                        sacrificed: Sequence[int]) -> Tuple[int, float]:
    """Compare ONLY the sacrificed positions. Returns (n_errors, rate).

    This is the one place both parties' bits are legitimately read together,
    and it reads them at the sacrificed indices ONLY. Passing indices that are
    not being discarded from the key would reintroduce the oracle; the caller
    is responsible for discarding exactly these positions.
    """
    if len(alice_bits) != len(bob_bits):
        raise ValueError("key material length mismatch")
    m = len(sacrificed)
    if m == 0:
        return 0, 0.0
    errors = 0
    for i in sacrificed:
        if int(alice_bits[i]) != int(bob_bits[i]):
            errors += 1
    return errors, errors / m


def qber_upper_bound(errors: int, n_sacrificed: int, n_retained: int,
                     epsilon: float = DEFAULT_EPSILON) -> float:
    """Serfling upper confidence bound on the QBER of the RETAINED bits.

    Serfling (1974), DOI:10.1214/aos/1176342611, bounds the population
    deviation for sampling without replacement. For N = m + n, with
    probability at least 1 - epsilon,

        Q_population - Q_sample <= t,
        t = sqrt((1 - (m-1)/N) * ln(1/epsilon) / (2m)).

    The identity Q_population - Q_sample = (n/N)(Q_retained - Q_sample)
    therefore gives Q_retained <= Q_sample + (N/n) * t. Here m is the
    sacrificed count and n the retained count. The retained-bit conversion
    is essential even when a large fraction of the block is sampled.

    Return an upper bound in [0, 1]. Do not cap it at 0.5: that would cease
    to cover retained rates above 0.5. finite_key_length explicitly returns
    no key for bounds >= 0.5. No sample or no retained bits returns 1.
    """
    if n_sacrificed <= 0 or n_retained <= 0:
        # Nothing was compared: the protocol learned nothing about the error
        # rate. The honest bound is the no-information one. This is NOT a
        # failure path to be silently swallowed -- callers gate on it.
        return 1.0
    if not (0.0 < epsilon < 1.0):
        raise ValueError("epsilon must be in (0,1)")
    m = int(n_sacrificed)
    total = m + int(n_retained)
    q_obs = errors / m
    fpc = 1.0 - (m - 1) / total if total > 0 else 1.0
    fpc = max(fpc, 0.0)
    t = math.sqrt(fpc * math.log(1.0 / epsilon) / (2.0 * m))
    return min(1.0, max(0.0, q_obs + (total / n_retained) * t))


def finite_key_length(n_retained: int, qber_upper: float,
                      qber_observed: float,
                      f_ec: float = DEFAULT_F_EC,
                      eps_cor: float = DEFAULT_EPSILON,
                      eps_pa: float = DEFAULT_EPSILON) -> Tuple[float, float]:
    """Composable secret key length after error correction + privacy amp.

    Follows the standard composable form (Renner 2005 leftover hashing;
    Tomamichel et al. 2012 for the finite-key accounting):

        ell = n[1 - h(Q_ub)] - leak_EC - log2(2/eps_cor) - 2 log2(1/(2 eps_pa))

    with leak_EC = n * f_ec * h(Q_observed) -- reconciliation leaks against the
    error rate actually seen, while privacy amplification must pay against the
    statistical UPPER BOUND, because that is what Eve could be hiding behind.
    Using Q_ub in both places would double-count the sampling penalty; using
    Q_observed in both would under-pay it. This asymmetry is the whole point of
    the finite-key analysis.

    Returns ``(ell, leak_ec)``; ``ell`` is clamped at 0 (no negative keys).
    """
    n = int(n_retained)
    if n <= 0:
        return 0.0, 0.0
    leak_ec = n * f_ec * binary_entropy(qber_observed)
    # Entropy decreases again above 0.5; it must never resurrect a key.
    if qber_upper >= 0.5:
        return 0.0, leak_ec
    privacy = n * (1.0 - binary_entropy(qber_upper))
    correctness_term = math.log2(2.0 / eps_cor)
    secrecy_term = 2.0 * math.log2(1.0 / (2.0 * eps_pa))
    ell = privacy - leak_ec - correctness_term - secrecy_term
    return max(0.0, ell), leak_ec


def finite_key_estimate(alice_bits: Sequence[int], bob_bits: Sequence[int],
                        rng: random.Random,
                        sacrifice_fraction: float = DEFAULT_SACRIFICE_FRACTION,
                        epsilon: float = DEFAULT_EPSILON,
                        f_ec: float = DEFAULT_F_EC) -> FiniteKeyResult:
    """One full non-oracle error-estimation round over a sifted block.

    Sacrifice -> compare (sacrificed only) -> bound -> pay. The returned
    ``qber_observed`` is what the PROTOCOL learned; it is an estimate with
    sampling noise, and it is deliberately NOT equal to the oracle QBER over
    the whole block. ``secret_fraction`` is per SIFTED bit, so it already
    carries the cost of the bits spent on estimation.
    """
    n_sifted = len(alice_bits)
    if n_sifted != len(bob_bits):
        raise ValueError("key material length mismatch")
    if not (0.0 <= sacrifice_fraction < 1.0):
        raise ValueError("sacrifice_fraction must be in [0,1)")
    m = int(round(n_sifted * sacrifice_fraction))
    m = max(0, min(m, n_sifted))
    sacrificed = sample_indices(n_sifted, m, rng)
    errors, q_obs = observed_error_rate(alice_bits, bob_bits, sacrificed)
    n_ret = n_sifted - m
    q_ub = qber_upper_bound(errors, m, n_ret, epsilon)
    ell, leak = finite_key_length(n_ret, q_ub, q_obs, f_ec=f_ec,
                                  eps_cor=epsilon, eps_pa=epsilon)
    frac = ell / n_sifted if n_sifted > 0 else 0.0
    return FiniteKeyResult(n_sifted=n_sifted, n_sacrificed=m, n_retained=n_ret,
                           errors_observed=errors, qber_observed=q_obs,
                           qber_upper=q_ub, secret_bits=ell,
                           secret_fraction=frac, leak_ec=leak)


def retained_bits(bits: Sequence[int], sacrificed: Sequence[int]) -> List[int]:
    """The key material that SURVIVES estimation (sacrificed bits are public)."""
    drop = set(int(i) for i in sacrificed)
    return [int(b) for i, b in enumerate(bits) if i not in drop]
