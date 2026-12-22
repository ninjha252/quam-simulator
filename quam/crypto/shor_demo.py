"""I3 layer 1 -- Shor's algorithm factoring 15, run on a quantum circuit simulator.

WHY IT IS HERE
--------------
The Q-day model (``quam.paper.qday``) treats "a quantum computer recovers the classical
key" as an event at a chosen time. This module shows the event rests on a real algorithm,
not a switch: quantum phase estimation over modular multiplication, run as an actual
circuit on the Qiskit statevector simulator, finds the period of 7^x mod 15 and from it
the factors 3 and 5 (Shor, SIAM J. Comput. 26(5):1484-1509, 1997).

WHAT IT DOES NOT SHOW (read this before quoting it)
---------------------------------------------------
* It does not show that anything larger is feasible. The modular-multiplication circuit
  below is the standard hand-compiled one for N = 15 and a in {2,4,7,8,11,13} (the
  textbook construction). Compiled demonstrations like this use knowledge of the answer
  and say nothing about scaling: Smolin, Smith & Vargo, Nature 499:163-165 (2013),
  arXiv 1301.7007, "We demonstrate how to factor products of large prime numbers using a
  compiled version of Shor's quantum factoring algorithm."
* The scale that matters comes from resource estimates, not from this toy. Gidney
  (arXiv 2505.15917, 2025): "a 2048 bit RSA integer could be factored in less than a week
  by a quantum computer with less than a million noisy qubits" (earlier estimate, Gidney
  and Ekera 2019: eight hours with 20 million noisy qubits). No such machine exists.

Deterministic: the phase distribution is read from the exact statevector, not sampled.
Skip-green if Qiskit is not installed.

Run:  python3 -m quam.crypto.shor_demo
"""

from __future__ import annotations

import sys
from fractions import Fraction
from math import gcd
from typing import Dict, List, Optional, Tuple

N_COUNT = 8          # counting qubits (phase precision 1/256)
N_MOD = 15
_ALLOWED_A = (2, 4, 7, 8, 11, 13)


def _c_amod15(a: int, power: int):
    """Controlled multiplication by a^power mod 15 (the textbook compiled gate)."""
    from qiskit import QuantumCircuit
    if a not in _ALLOWED_A:
        raise ValueError(f"a must be one of {_ALLOWED_A} for the compiled N=15 circuit")
    U = QuantumCircuit(4)
    for _ in range(power):
        if a in (2, 13):
            U.swap(2, 3); U.swap(1, 2); U.swap(0, 1)
        if a in (7, 8):
            U.swap(0, 1); U.swap(1, 2); U.swap(2, 3)
        if a in (4, 11):
            U.swap(1, 3); U.swap(0, 2)
        if a in (7, 11, 13):
            for q in range(4):
                U.x(q)
    gate = U.to_gate()
    gate.name = f"{a}^{power} mod 15"
    return gate.control()


def _inverse_qft(n: int):
    from qiskit import QuantumCircuit
    qc = QuantumCircuit(n)
    for q in range(n // 2):
        qc.swap(q, n - q - 1)
    for j in range(n):
        for m in range(j):
            qc.cp(-3.141592653589793 / float(2 ** (j - m)), m, j)
        qc.h(j)
    qc.name = "QFT^-1"
    return qc


def phase_distribution(a: int = 7) -> Dict[int, float]:
    """Exact probability of each counting-register outcome (statevector, no sampling)."""
    from qiskit import QuantumCircuit
    from qiskit.quantum_info import Statevector
    qc = QuantumCircuit(N_COUNT + 4)
    for q in range(N_COUNT):
        qc.h(q)
    qc.x(N_COUNT)                      # work register starts in |1>
    for q in range(N_COUNT):
        qc.append(_c_amod15(a, 2 ** q), [q] + [N_COUNT + i for i in range(4)])
    qc.append(_inverse_qft(N_COUNT).to_gate(), range(N_COUNT))
    probs = Statevector.from_instruction(qc).probabilities(list(range(N_COUNT)))
    return {k: float(p) for k, p in enumerate(probs) if p > 1e-9}


def factor_15(a: int = 7) -> Dict[str, object]:
    """Run the circuit, turn each observed phase into a period guess, return the factors."""
    dist = phase_distribution(a)
    found: List[int] = []
    periods: Dict[int, Optional[int]] = {}
    for outcome, p in sorted(dist.items()):
        phase = outcome / 2 ** N_COUNT
        r = Fraction(phase).limit_denominator(N_MOD).denominator
        periods[outcome] = r
        if r % 2 == 0 and pow(a, r, N_MOD) == 1:
            for g in (gcd(pow(a, r // 2) - 1, N_MOD), gcd(pow(a, r // 2) + 1, N_MOD)):
                if 1 < g < N_MOD and g not in found:
                    found.append(g)
    p_success = sum(p for o, p in dist.items()
                    if periods[o] % 2 == 0 and pow(a, periods[o], N_MOD) == 1
                    and 1 < gcd(pow(a, periods[o] // 2) - 1, N_MOD) < N_MOD)
    return {"a": a, "distribution": dist, "periods": periods,
            "factors": sorted(found), "p_success_per_shot": p_success}


def main() -> int:
    try:
        import qiskit  # noqa: F401
    except Exception:
        print("  SKIPPED: qiskit not installed (skip-green)")
        print("SHOR N=15 DEMO SELFTEST OK")
        return 0
    ok = True
    res = factor_15(7)
    dist = res["distribution"]
    # The period of 7^x mod 15 is 4, so the counting register peaks at 0, 64, 128, 192.
    peaks = sorted(dist)
    ok1 = peaks == [0, 64, 128, 192] and all(abs(p - 0.25) < 1e-9 for p in dist.values())
    print(f"  [{'PASS' if ok1 else 'FAIL'}] [1] PHASE ESTIMATION: the counting register "
          f"peaks at {peaks} (phases 0, 1/4, 1/2, 3/4), each with probability 0.25 -- the "
          f"signature of period 4")
    ok &= ok1
    ok2 = res["factors"] == [3, 5]
    print(f"  [{'PASS' if ok2 else 'FAIL'}] [2] FACTORS: period 4 gives gcd(7^2 -+ 1, 15) = "
          f"{res['factors']}; a single run succeeds with probability "
          f"{res['p_success_per_shot']:.2f}")
    ok &= ok2
    # Every allowed base factors 15 (a period-2 base like 4 or 11 still works).
    all_ok = all(factor_15(a)["factors"] == [3, 5] for a in _ALLOWED_A)
    print(f"  [{'PASS' if all_ok else 'FAIL'}] [3] EVERY COMPILED BASE {_ALLOWED_A} factors 15")
    ok &= all_ok
    print("  [note] a compiled N=15 circuit says nothing about scaling (Smolin et al., "
          "Nature 2013); RSA-2048 needs < 1M noisy qubits for < 1 week by the best "
          "published estimate (Gidney 2025), and no such machine exists")
    print("SHOR N=15 DEMO SELFTEST " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
