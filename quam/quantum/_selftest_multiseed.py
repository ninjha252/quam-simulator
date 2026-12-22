"""F3 self-test: multi-seed statistics replacing single-seed point checks.

WHY
---
F1 pins absolute SeQUeNCe values at ONE seed (seed 7). F2's determinism check
is also a single-seed point check. A single seed cannot distinguish "this is
the physics" from "this is what seed 7 happened to do", and it cannot say how
much run-to-run variance a pin is hiding. This module replaces the point claim
with a statistical one: over N seeds, the mean +/- Student-t CI, and the pin must
agree with the across-seed MEAN within F1's own tolerances. (An earlier draft required
the pin to lie inside the CI of the mean; that is statistically wrong for a single
observation and was replaced before gating, see check [4] below.)

Reuses ``quam.analysis.batch.aggregate`` (Student-t CI, already gated)
rather than reimplementing the statistics, and ``_selftest_pins.
_measure_link`` for the live runs rather than duplicating the harness.

Claims proven here:
  [1] UNBIASED   -- E2's sacrifice-based estimator is unbiased for the true
                    QBER: over many seeds its mean CI covers the oracle value.
  [2] NEG-CONTROL-- a deliberately biased estimator is EXCLUDED by that same
                    CI, so [1] is a real test and not a wide-interval tautology.
  [3] VARIANCE   -- the spread a single seed hides is measured and non-zero.
  [4] PINS-AGREE -- (venv) the multi-seed MEAN agrees with F1's single-seed
                    pins within F1's own tolerances (+-20% QBER / +-8% rate), so
                    the pins are physics at the resolution they claim. The seed
                    sensitivity (pin distance from the mean, in population sd over
                    five seeds) is reported, not asserted.
"""

from __future__ import annotations

import random
import statistics
import sys
from typing import List, Optional

from quam.analysis.batch import aggregate
from quam.quantum import finite_key as fk
from quam.quantum import _selftest_pins as pins

#: Seeds for the always-runs statistical claims. PROJECT-OWN: 60 keeps the
#: Student-t interval tight enough for [2] to exclude a 0.01 bias while the
#: module stays sub-second.
_N_SEEDS_MATH = 60

#: Seeds for the live-substrate claim. PROJECT-OWN and deliberately small:
#: each seed spawns a real SeQUeNCe worker, so this trades interval width for
#: runtime. 5 seeds still gives 4 dof, enough for a meaningful t-interval.
_N_SEEDS_LIVE = 5

#: Distance used for the live multi-seed check (one of F1's pinned distances).
_LIVE_DISTANCE_KM = 25.0


def _noisy_pair(n: int, qber: float, rng: random.Random):
    a = [rng.randint(0, 1) for _ in range(n)]
    b = [(1 - x) if rng.random() < qber else x for x in a]
    return a, b


def main() -> int:
    ok = True

    # ---- [1] the E2 estimator is UNBIASED ---------------------------------
    src = random.Random(20260921)
    a, b = _noisy_pair(6000, 0.05, src)
    oracle = sum(1 for x, y in zip(a, b) if x != y) / len(a)
    ests = [fk.finite_key_estimate(a, b, random.Random(s)).qber_observed
            for s in range(_N_SEEDS_MATH)]
    st = aggregate(ests, confidence=0.95)
    covers = st.ci_low <= oracle <= st.ci_high
    print(f"  [{'PASS' if covers else 'FAIL'}] [1] UNBIASED: over {_N_SEEDS_MATH} seeds the "
          f"estimate is {st.mean:.6f} [{st.ci_low:.6f}, {st.ci_high:.6f}] (95% t) and COVERS "
          f"the oracle {oracle:.6f}")
    ok &= covers

    # ---- [2] NEG-CONTROL: a biased estimator is excluded ------------------
    BIAS = 0.01
    biased = [e + BIAS for e in ests]
    stb = aggregate(biased, confidence=0.95)
    excluded = not (stb.ci_low <= oracle <= stb.ci_high)
    print(f"  [{'PASS' if excluded else 'FAIL'}] [2] NEG-CONTROL: the same CI EXCLUDES a "
          f"+{BIAS} biased estimator ({stb.mean:.6f} [{stb.ci_low:.6f}, {stb.ci_high:.6f}]) "
          f"-- [1] is not a wide-interval tautology")
    ok &= excluded

    # ---- [3] VARIANCE a single seed hides ---------------------------------
    spread = max(ests) - min(ests)
    sd = statistics.pstdev(ests)
    hides = spread > 0.0 and sd > 0.0
    print(f"  [{'PASS' if hides else 'FAIL'}] [3] VARIANCE: single-seed point checks hide a "
          f"spread of {spread:.6f} (sd {sd:.6f}) across {_N_SEEDS_MATH} seeds -- "
          f"min {min(ests):.6f}, max {max(ests):.6f}")
    ok &= hides

    # ---- [4] F1's pins agree with the multi-seed mean (venv-gated) --------
    if not pins._venv_available():
        print("  [SKIP] [4] PINS-AGREE: SeQUeNCe venv absent (skip-green, as F1 does)")
    else:
        qber_pin, rate_pin = pins._PINS[_LIVE_DISTANCE_KM]
        qs: List[float] = []
        rs: List[float] = []
        for s in range(1, _N_SEEDS_LIVE + 1):
            got = pins._measure_link(_LIVE_DISTANCE_KM, seed=s)
            if got is None:
                print("  [SKIP] [4] PINS-AGREE: provider fell back to analytic (skip-green)")
                qs = []
                break
            q, r, _n = got
            qs.append(q)
            rs.append(r)
        if qs:
            sq = aggregate(qs, confidence=0.95)
            sr = aggregate(rs, confidence=0.95)
            # The claim worth testing is that the pin is PHYSICS at the resolution
            # the pin itself claims: the across-seed mean must agree with the pin
            # to within F1's OWN stated tolerance (+-20% QBER / +-8% rate).
            #
            # NOT tested: whether the pin falls inside the CI of the mean. That
            # would be a statistical error -- the CI of a mean narrows as 1/sqrt(n)
            # and a single observation has no reason to lie inside it. Demanding
            # that made this check fail on a pin that is in fact fine (the 25 km
            # rate: pin 1268.52, 5-seed mean 1253.97, a 1.1% gap against a tolerance
            # of 8%). Recorded so the stricter form is not "restored" later.
            q_tol = pins._QBER_REL_TOL * qber_pin
            r_tol = pins._RATE_REL_TOL * rate_pin
            q_ok = abs(sq.mean - qber_pin) <= q_tol
            r_ok = abs(sr.mean - rate_pin) <= r_tol
            both = q_ok and r_ok
            # Disclose the seed sensitivity the single-seed pin hides: how far the
            # pinned seed sits from the across-seed population, in sd.
            q_sd = statistics.pstdev(qs) if len(qs) > 1 else 0.0
            r_sd = statistics.pstdev(rs) if len(rs) > 1 else 0.0
            q_z = abs(qber_pin - sq.mean) / q_sd if q_sd > 0 else float("nan")
            r_z = abs(rate_pin - sr.mean) / r_sd if r_sd > 0 else float("nan")
            print(f"  [{'PASS' if both else 'FAIL'}] [4] PINS-AGREE @{_LIVE_DISTANCE_KM}km over "
                  f"{_N_SEEDS_LIVE} seeds: QBER mean {sq.mean:.6f} vs pin {qber_pin} "
                  f"(|d|={abs(sq.mean-qber_pin):.6f} <= tol {q_tol:.6f}) {'OK' if q_ok else 'OUT'}; "
                  f"rate mean {sr.mean:.2f} vs pin {rate_pin} "
                  f"(|d|={abs(sr.mean-rate_pin):.2f} <= tol {r_tol:.2f}) {'OK' if r_ok else 'OUT'}. "
                  f"SEED SENSITIVITY (the point a single seed hides): the pinned seed sits "
                  f"{q_z:.1f} sd (QBER) / {r_z:.1f} sd (rate) from the across-seed mean")
            ok &= both

    print("MULTI-SEED STATISTICAL TESTS (F3) SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
