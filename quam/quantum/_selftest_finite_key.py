"""E2 self-test: the QBER is a real estimate, not a simulator oracle.

Positive claims proven here:
  [1] STRUCTURAL   -- the estimator provably never reads a retained bit.
  [2] NOT-THE-ORACLE -- the reported QBER differs from the whole-block oracle
                      (it has sampling noise) yet converges to it as m grows.
  [3] COVERAGE     -- the Serfling bound really is a 1-eps upper bound: over
                      many trials the true retained QBER exceeds it at most
                      eps of the time. Tested at a LOOSE eps where failures are
                      observable; a tight eps would make the test vacuous.
  [4] NEG-CONTROL  -- a deliberately-wrong bound (the naive "just use Qobs")
                      UNDER-covers badly, so [3] is a real check.
  [5] ASYMPTOTE    -- as n grows the secret fraction converges to the
                      Shor-Preskill value, and the f_ec=1 zero-crossing
                      reproduces E10's already-gated 0.110 pin.
  [6] PENALTY      -- finite blocks really do cost: the fraction is strictly
                      below the asymptote and monotone in n.
  [7] DETERMINISM  -- same seed bit-identical, different seed differs.
"""

from __future__ import annotations

import inspect
import random
import sys
from typing import List, Tuple

from quam.quantum import finite_key as fk


def _noisy_pair(n: int, qber: float, rng: random.Random) -> Tuple[List[int], List[int]]:
    a = [rng.randint(0, 1) for _ in range(n)]
    b = [(1 - x) if rng.random() < qber else x for x in a]
    return a, b


def _oracle(a: List[int], b: List[int]) -> float:
    return sum(1 for x, y in zip(a, b) if x != y) / len(a)


def _true_retained_qber(a, b, sacrificed) -> float:
    drop = set(sacrificed)
    pairs = [(x, y) for i, (x, y) in enumerate(zip(a, b)) if i not in drop]
    if not pairs:
        return 0.0
    return sum(1 for x, y in pairs if x != y) / len(pairs)


def exact_coverage_grid():
    """Enumerate Hypergeom(N,K,m), every K and supported sample error count.

    Integer combination weights and recurrence avoid Monte Carlo and tail
    underflow. Each row reports the maximum violation probability over K.
    """
    from math import comb
    from fractions import Fraction

    rows = []
    for total in (100, 200, 1000):
        for fraction in (0.1, 0.3, 0.5, 0.7):
            m = int(total * fraction)
            n = total - m
            denominator = comb(total, m)
            for eps in (0.05, 1e-3):
                bounds = [fk.qber_upper_bound(x, m, n, epsilon=eps)
                          for x in range(m + 1)]
                worst_num, worst_k = 0, 0
                counterexample = None
                for k in range(total + 1):
                    lo, hi = max(0, m - (total - k)), min(m, k)
                    weight = comb(k, lo) * comb(total - k, m - lo)
                    violation_num = 0
                    total_weight = 0
                    for x in range(lo, hi + 1):
                        total_weight += weight
                        if (k - x) / n > bounds[x]:
                            violation_num += weight
                        if x < hi:
                            weight = (weight * (k - x) * (m - x)
                                      // ((x + 1) * (total - k - m + x + 1)))
                    assert total_weight == denominator
                    if violation_num > worst_num:
                        worst_num, worst_k = violation_num, k
                    if total == 200 and m == 100 and k == 60 and eps == 0.05:
                        counterexample = violation_num / denominator
                assert Fraction(worst_num, denominator) <= Fraction(str(eps)), (
                    total, m, eps, worst_k, worst_num / denominator)
                rows.append((total, m, eps, worst_k, worst_num / denominator))
                if counterexample is not None:
                    assert counterexample <= eps
                    print(f"[M-2] N=200,m=100,K=60,eps=0.05: {counterexample:.12g}")
    return rows


def _check_exact_coverage_and_no_key() -> None:
    for total, m, eps, k, probability in exact_coverage_grid():
        print(f"[M-2] N={total} m={m} eps={eps:g} worst_K={k} "
              f"violation={probability:.12g} <= eps OK")
    for bound in (0.5, 0.6, 0.9, 1.0):
        ell, leak = fk.finite_key_length(1000000, bound, 0.0)
        assert ell == 0.0 and leak == 0.0, "no-key region resurrected a key"
    assert fk.finite_key_length(1, 0.0, 0.0)[0] == 0.0
    assert fk.qber_upper_bound(0, 0, 100) == 1.0
    assert fk.qber_upper_bound(0, 100, 0) == 1.0
    assert fk.finite_key_length(0, 1.0, 0.0) == (0.0, 0.0)
    # A non-vacuous large block must still yield a positive key.
    ub = fk.qber_upper_bound(100, 10000, 90000)
    assert fk.finite_key_length(90000, ub, 0.01)[0] > 0
    print("[M-2] no-key region and positive-key control OK")


def main() -> int:
    _check_exact_coverage_and_no_key()
    ok = True

    # -- [1] STRUCTURAL: the estimator cannot see retained bits --------------
    # observed_error_rate's ONLY loop is over the sacrificed indices. Assert
    # that structurally (source inspection), so a future refactor that starts
    # scanning the full block fails loudly here rather than silently
    # reintroducing the oracle.
    src = inspect.getsource(fk.observed_error_rate)
    body = src.split('"""')[-1]
    structural = ("for i in sacrificed" in body
                  and "enumerate(" not in body
                  and "zip(" not in body)
    print(f"  [{'PASS' if structural else 'FAIL'}] [1] STRUCTURAL: observed_error_rate iterates "
          f"ONLY the sacrificed indices (no full-block zip/enumerate)")
    ok &= structural

    # -- [2] NOT-THE-ORACLE --------------------------------------------------
    rng = random.Random(1234)
    a, b = _noisy_pair(8192, 0.06, rng)
    oracle = _oracle(a, b)
    r_small = fk.finite_key_estimate(a, b, random.Random(1), sacrifice_fraction=0.02)
    differs = abs(r_small.qber_observed - oracle) > 1e-12
    # convergence: average |estimate - oracle| must shrink as the sample grows
    def mean_abs_err(frac: float) -> float:
        errs = [abs(fk.finite_key_estimate(a, b, random.Random(s),
                                           sacrifice_fraction=frac).qber_observed - oracle)
                for s in range(40)]
        return sum(errs) / len(errs)
    e_small, e_big = mean_abs_err(0.02), mean_abs_err(0.40)
    converges = e_big < e_small
    print(f"  [{'PASS' if differs and converges else 'FAIL'}] [2] NOT-THE-ORACLE: estimate "
          f"{r_small.qber_observed:.6f} != oracle {oracle:.6f}; mean|err| shrinks "
          f"{e_small:.5f} (m=2%) -> {e_big:.5f} (m=40%)")
    ok &= (differs and converges)

    # -- [3] COVERAGE of the Serfling bound ----------------------------------
    # Loose eps so violations are observable at all. Expect empirical violation
    # rate <= eps (with slack for the finite number of trials).
    EPS = 0.10
    TRIALS = 600
    N = 2000
    viol = 0
    for s in range(TRIALS):
        rg = random.Random(90000 + s)
        aa, bb = _noisy_pair(N, 0.05, rg)
        m = int(N * 0.1)
        idx = fk.sample_indices(N, m, rg)
        errs, _ = fk.observed_error_rate(aa, bb, idx)
        ub = fk.qber_upper_bound(errs, m, N - m, epsilon=EPS)
        if _true_retained_qber(aa, bb, idx) > ub:
            viol += 1
    rate = viol / TRIALS
    covered = rate <= EPS
    print(f"  [{'PASS' if covered else 'FAIL'}] [3] COVERAGE: true retained QBER exceeded the "
          f"bound {viol}/{TRIALS} = {rate:.4f} <= eps {EPS}")
    ok &= covered

    # -- [4] NEG-CONTROL: the naive bound under-covers ------------------------
    naive_viol = 0
    for s in range(TRIALS):
        rg = random.Random(90000 + s)
        aa, bb = _noisy_pair(N, 0.05, rg)
        m = int(N * 0.1)
        idx = fk.sample_indices(N, m, rg)
        _, q_obs = fk.observed_error_rate(aa, bb, idx)
        if _true_retained_qber(aa, bb, idx) > q_obs:   # no confidence margin
            naive_viol += 1
    naive_rate = naive_viol / TRIALS
    neg_ok = naive_rate > EPS * 3
    print(f"  [{'PASS' if neg_ok else 'FAIL'}] [4] NEG-CONTROL: dropping the Serfling margin "
          f"under-covers at {naive_rate:.4f} (>> eps {EPS}) -- so [3] is not vacuous")
    ok &= neg_ok

    # -- [5] ASYMPTOTE + the E10 zero-crossing cross-check -------------------
    Q = 0.05
    fracs = []
    for n in [10**5, 10**6, 10**7, 10**8]:
        m = int(n * 0.1); nret = n - m
        ub = fk.qber_upper_bound(int(round(m * Q)), m, nret)
        ell, _ = fk.finite_key_length(nret, ub, Q, f_ec=1.0)
        fracs.append(ell / n)
    asym = (1 - 2 * fk.binary_entropy(Q)) * 0.9      # x0.9 = the 10% sacrifice
    approaches = abs(fracs[-1] - asym) < 0.01 and fracs[-1] < asym
    # zero-crossing by bisection at huge n, f_ec=1 -> Shor-Preskill 11%
    n = 10**9; m = int(n * 0.1); nret = n - m
    lo, hi = 0.0, 0.5
    for _ in range(60):
        mid = (lo + hi) / 2
        ub = fk.qber_upper_bound(int(round(m * mid)), m, nret)
        ell, _ = fk.finite_key_length(nret, ub, mid, f_ec=1.0)
        if ell > 0: lo = mid
        else: hi = mid
    crossing_ok = abs(lo - 0.110) < 0.002
    print(f"  [{'PASS' if approaches and crossing_ok else 'FAIL'}] [5] ASYMPTOTE: frac -> "
          f"{fracs[-1]:.5f} vs Shor-Preskill {asym:.5f} (from below); f_ec=1 zero-crossing "
          f"{lo:.5f} reproduces E10's gated 0.110 pin")
    ok &= (approaches and crossing_ok)

    # -- [6] the finite-key PENALTY is real and monotone ---------------------
    monotone = all(fracs[i] < fracs[i + 1] for i in range(len(fracs) - 1))
    strictly_below = all(f < asym for f in fracs)
    print(f"  [{'PASS' if monotone and strictly_below else 'FAIL'}] [6] PENALTY: secret fraction "
          f"strictly below the asymptote and monotone in block size "
          f"{[round(f, 4) for f in fracs]}")
    ok &= (monotone and strictly_below)

    # -- [7] DETERMINISM ------------------------------------------------------
    r1 = fk.finite_key_estimate(a, b, random.Random(5)).as_dict()
    r2 = fk.finite_key_estimate(a, b, random.Random(5)).as_dict()
    same_seed = (r1 == r2)
    # Different seeds must draw a DIFFERENT SUBSET. They need not produce a
    # different summary: errors_observed is a coarse integer statistic (~48 of
    # 819 here), so distinct subsets collide on it often -- an observed, not
    # assumed, property. Assert on the sampled indices, which is where the
    # seed dependence actually lives, and on the subset-level spread.
    idx_a = fk.sample_indices(8192, 819, random.Random(5))
    idx_b = fk.sample_indices(8192, 819, random.Random(5))
    idx_c = fk.sample_indices(8192, 819, random.Random(6))
    subsets_ok = (idx_a == idx_b) and (idx_a != idx_c)
    spread = len({fk.finite_key_estimate(a, b, random.Random(s)).errors_observed
                  for s in range(30)})
    det = same_seed and subsets_ok and spread > 1
    print(f"  [{'PASS' if det else 'FAIL'}] [7] DETERMINISM: same-seed bit-identical and "
          f"same subset; different seed draws a different subset; {spread} distinct error "
          f"counts over 30 seeds (coarse statistic, collisions expected)")
    ok &= det

    print("FINITE-KEY ERROR ESTIMATION (E2) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
