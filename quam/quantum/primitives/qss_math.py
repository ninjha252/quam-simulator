"""Pure math for Shamir (k,n)-threshold secret sharing (QSS authorization gate).

The scheme (cross-checked
against the standard textbook construction): a degree-``(k-1)`` polynomial over
``GF(prime)`` splits a secret into ``n`` shares, any ``k`` of which reconstruct
it via Lagrange interpolation; fewer than ``k`` shares reveal
information-theoretically nothing about the secret -- this is Shamir's own
proven classical property, not something quantum mechanics adds. **The
"quantum" part of QSS in this project is the QKD-secured TRANSPORT of shares**
(modeled at the provider layer, in ``quam/proto/quantum/qss.py``, not here) --
stated plainly per the design's explicit "say so, do not overclaim
quantum-ness" instruction. This module is the classical secret-splitting math
only, deliberately pure (no ``WorldState``/``Message`` import, independently
unit-testable).
"""
from __future__ import annotations

import random
from typing import Dict, Optional

# 2**61 - 1, the Mersenne prime M61 -- a standard, well-known, citable prime
# (not independently re-derived or tuned). Large enough that a random
# secret/share value space of this size is an entirely adequate
# authorization-token field for this use case.
DEFAULT_PRIME: int = 2305843009213693951


def shamir_split(secret: int, k: int, n: int, prime: int, rng: random.Random) -> Dict[int, int]:
    """Split ``secret`` into ``n`` shares such that any ``k`` reconstruct it.

    Returns ``{x_i: y_i}`` for ``x_i = 1..n`` (``x=0`` is reserved for the
    secret itself, per the standard Shamir convention, and is never handed
    out as a share).
    """
    if not (1 <= k <= n):
        raise ValueError(f"need 1 <= k <= n, got k={k} n={n}")
    if not (0 <= secret < prime):
        raise ValueError(f"secret must be in [0, prime), got {secret}")
    # Degree-(k-1) polynomial: a_0 = secret, a_1..a_{k-1} random in [0, prime).
    coeffs = [secret] + [rng.randrange(0, prime) for _ in range(k - 1)]
    shares: Dict[int, int] = {}
    for x in range(1, n + 1):
        y = 0
        for power, a in enumerate(coeffs):
            y = (y + a * pow(x, power, prime)) % prime
        shares[x] = y
    return shares


def shamir_reconstruct(shares: Dict[int, int], k: int, prime: int) -> Optional[int]:
    """Reconstruct the secret from >= ``k`` shares via Lagrange interpolation at x=0.

    Returns ``None`` if fewer than ``k`` shares are given -- a hard failure,
    never a silently-wrong partial value (per the design's explicit
    contract: "must NOT silently return a wrong/partial value").
    """
    if len(shares) < k:
        return None
    xs = list(shares.keys())[:k]
    secret = 0
    for xi in xs:
        yi = shares[xi]
        num, den = 1, 1
        for xj in xs:
            if xj == xi:
                continue
            num = (num * (-xj)) % prime
            den = (den * (xi - xj)) % prime
        # Modular inverse via Fermat's little theorem (prime modulus).
        term = (yi * num * pow(den, prime - 2, prime)) % prime
        secret = (secret + term) % prime
    return secret % prime
