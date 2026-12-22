"""Self-test for the pure Shamir (k,n)-threshold math (``qss_math.py``).

Standalone, no ``WorldState``/``Protocol``/scenario dependency. Proves the
expected textbook properties:

  1. Any ``k`` of ``n`` shares reconstruct the exact original secret via
     Lagrange interpolation, for multiple (k, n) shapes.
  2. Fewer than ``k`` shares are a hard failure (``None``), never a
     silently-wrong/partial value (the design's explicit contract).
  3. Different ``k``-subsets of the same share set reconstruct the SAME
     secret (the interpolating polynomial is unique).
  4. A wrong/tampered share value reconstructs to the WRONG secret rather
     than raising or silently "mostly working" -- i.e. reconstruction is
     exact-input-sensitive, not fuzzy/error-tolerant.
  5. Determinism: same ``(secret, k, n, prime, seed)`` -> bit-identical
     share values across independent runs.
  6. Shares alone (without reconstruction) reveal nothing structural: two
     different secrets produce share sets with no obvious relationship
     (a lightweight sanity check, not a formal information-theoretic proof
     -- that property is Shamir's own well-established one, cited in the
     design, not re-derived here).

Run:  python3 -m quam.quantum.primitives._selftest_qss_math
"""
from __future__ import annotations

import random

from .qss_math import DEFAULT_PRIME, shamir_reconstruct, shamir_split


def _check_reconstruct_various_shapes() -> None:
    rng = random.Random(1)
    shapes = [(2, 3), (3, 5), (1, 1), (5, 5), (4, 9)]
    for k, n in shapes:
        secret = rng.randrange(0, DEFAULT_PRIME)
        shares = shamir_split(secret, k, n, DEFAULT_PRIME, rng)
        assert len(shares) == n
        assert set(shares.keys()) == set(range(1, n + 1)), "x=0 must never be handed out"

        # Exactly k shares (first k by insertion order) reconstruct exactly.
        subset = dict(list(shares.items())[:k])
        got = shamir_reconstruct(subset, k, DEFAULT_PRIME)
        assert got == secret, f"(k={k},n={n}): reconstruct({subset}) = {got} != secret {secret}"

        # All n shares (>= k) also reconstruct exactly.
        got_all = shamir_reconstruct(shares, k, DEFAULT_PRIME)
        assert got_all == secret
    print(f"[1] reconstruction exact for shapes {shapes} OK")


def _check_insufficient_shares_hard_failure() -> None:
    rng = random.Random(2)
    secret = rng.randrange(0, DEFAULT_PRIME)
    k, n = 3, 5
    shares = shamir_split(secret, k, n, DEFAULT_PRIME, rng)

    for n_given in range(0, k):
        subset = dict(list(shares.items())[:n_given])
        result = shamir_reconstruct(subset, k, DEFAULT_PRIME)
        assert result is None, (
            f"expected None with only {n_given} < k={k} shares, got {result} "
            f"(must be a hard failure, never a silently-wrong partial value)"
        )
    print(f"[2] fewer than k={k} shares -> hard failure (None), never a wrong partial value OK")


def _check_different_k_subsets_agree() -> None:
    rng = random.Random(3)
    secret = rng.randrange(0, DEFAULT_PRIME)
    k, n = 3, 7
    shares = shamir_split(secret, k, n, DEFAULT_PRIME, rng)
    items = list(shares.items())

    subset_a = dict(items[0:3])
    subset_b = dict(items[2:5])
    subset_c = dict(items[4:7])
    got_a = shamir_reconstruct(subset_a, k, DEFAULT_PRIME)
    got_b = shamir_reconstruct(subset_b, k, DEFAULT_PRIME)
    got_c = shamir_reconstruct(subset_c, k, DEFAULT_PRIME)
    assert got_a == got_b == got_c == secret, (
        f"different k-subsets disagree: {got_a}, {got_b}, {got_c} (secret={secret})"
    )
    print("[3] independent k-subsets of the same share set agree on the SAME secret OK")


def _check_tampered_share_breaks_reconstruction() -> None:
    rng = random.Random(4)
    secret = rng.randrange(0, DEFAULT_PRIME)
    k, n = 2, 3
    shares = shamir_split(secret, k, n, DEFAULT_PRIME, rng)

    tampered = dict(shares)
    some_x = next(iter(tampered))
    tampered[some_x] = (tampered[some_x] + 1) % DEFAULT_PRIME
    got = shamir_reconstruct(tampered, k, DEFAULT_PRIME)
    assert got != secret, "a single tampered share value reconstructed to the CORRECT secret"
    print("[4] tampering one share value breaks reconstruction (wrong secret, not an error/no-op) OK")


def _check_determinism() -> None:
    def _run():
        rng = random.Random(999)
        secret = rng.randrange(0, DEFAULT_PRIME)
        split_rng = random.Random(555)
        return secret, shamir_split(secret, 2, 4, DEFAULT_PRIME, split_rng)

    secret1, shares1 = _run()
    secret2, shares2 = _run()
    assert secret1 == secret2 and shares1 == shares2, "not deterministic across identical-seed runs"
    print("[5] determinism: identical seeds -> bit-identical secret + shares OK")


def _check_shares_differ_across_secrets() -> None:
    rng = random.Random(5)
    k, n = 2, 3
    secret_a = rng.randrange(0, DEFAULT_PRIME)
    secret_b = rng.randrange(0, DEFAULT_PRIME)
    assert secret_a != secret_b
    shares_a = shamir_split(secret_a, k, n, DEFAULT_PRIME, rng)
    shares_b = shamir_split(secret_b, k, n, DEFAULT_PRIME, rng)
    assert shares_a != shares_b, "different secrets produced identical share sets"
    print("[6] different secrets -> different share sets (sanity check) OK")


def _check_bounds_validation() -> None:
    rng = random.Random(6)
    try:
        shamir_split(5, k=0, n=3, prime=DEFAULT_PRIME, rng=rng)
        raise AssertionError("expected ValueError for k=0")
    except ValueError:
        pass
    try:
        shamir_split(5, k=4, n=3, prime=DEFAULT_PRIME, rng=rng)
        raise AssertionError("expected ValueError for k>n")
    except ValueError:
        pass
    try:
        shamir_split(DEFAULT_PRIME, k=2, n=3, prime=DEFAULT_PRIME, rng=rng)
        raise AssertionError("expected ValueError for secret >= prime")
    except ValueError:
        pass
    print("[7] bounds validation (k<=n, 0<=secret<prime) rejects malformed calls OK")


def main() -> int:
    _check_reconstruct_various_shapes()
    _check_insufficient_shares_hard_failure()
    _check_different_k_subsets_agree()
    _check_tampered_share_breaks_reconstruction()
    _check_determinism()
    _check_shares_differ_across_secrets()
    _check_bounds_validation()
    print("QSS MATH SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
