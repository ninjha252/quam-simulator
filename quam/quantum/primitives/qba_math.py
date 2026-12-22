"""Q-BA (Quantum-Digital-Signature-authenticated Byzantine Agreement) — pure math.

Checked against two fetched primary sources: the
real, published, experimentally-demonstrated "beats classical 3f+1" result does
**NOT** use multipartite (GHZ) entanglement — it uses Quantum Digital Signatures
(OTUH-QDS, the SAME primitive this project uses for QDS):

* Weng, Gao, Bao, Li, Liu, Xie, Lu, Yin, Chen, "Beating the fault-tolerance
  bound and security loopholes for Byzantine agreement with a quantum
  solution," Research 6, 0272 (2023) — arXiv:2206.09159. Verbatim: *"quantum
  entanglement is not necessary to break the 1/3 fault-tolerance bound... weaker
  correlation, such as asymmetric relationship of quantum digital signature,
  can also work."* Achieves ``n >= 2f+1`` (nearly-1/2 fault tolerance).
* Jing, Qian, Weng, ... Yin, Jiang, Niu, Lu, "Experimental Quantum Byzantine
  Agreement on a Three-User Quantum Network with Integrated Photonics,"
  Science Advances 10, eadp2877 (2024) — arXiv:2403.11441. Demonstrates the
  same bound on a real 3-user network using **pairwise Bell pairs** (not GHZ)
  + OTUH-QDS (512-bit signatures, forgery probability ~2.9e-16).
* The relaxation that makes ``n=3, f=1`` solvable at all is **detectable**
  Byzantine agreement (Fitzi, Gottesman, Hirt, Holenstein, Smith, PODC 2002):
  honest parties either commit the correct decision or jointly **abort** to a
  safe default — they never commit two different values, and never commit a
  forged one, but "always agree" is not claimable. Every function below
  implements this detectable-BA relaxation, not unconditional agreement.

**This project's own reasoning (NOT from the cited literature, which does not
cover this specific pairing — flagged exactly like ``kak_math.QBER_eff`` /
``qcka_math.ghz_fidelity_to_errors``):** mapping the QDS-authenticated
``n>=2f+1`` agreement onto THIS codebase's threat model. The real attack this
secures against is a *compromised-but-credentialed* MGCC
(``InsiderThreatAttack``, ``quam/threats/attacks.py:350-443``) forging a
catastrophic ``forced_shed_frac`` decision during a multi-round agreement —
lifting QSS's own "a single compromised MGCC supplies at most its own share"
property from a static k-of-n share-check to a live multi-round agreement.
Two DISTINCT mechanisms defeat the Byzantine node's lie — they must not be
conflated (corrected):
(1) a **two-faced proposer** — one that signs decision ``D`` to one peer and
a different ``D'`` to another — is defeated by :func:`detectable_agree`'s
**disagreement check**: BOTH signatures are perfectly genuine (each verifies),
so this does NOT rest on unforgeability; the abort happens because a common
honest party that receives both conflicting *verified* copies (via
relay/forwarding) cannot commit either. That defense is **load-bearing on the
cross-relay actually delivering both copies to a common resolver** — assumed
perfect in this single-process co-simulation, a disclosed simplification.
(2) A **fabricated or tampered** copy (invented/altered by a relay or third
party) is defeated by **QDS unforgeability**: it fails signature verification
and is discarded. Note the guarantee is agreement/consistency + attribution,
NOT content validation — a *consistent* compromised proposer's single genuine
value is committed (see :func:`detectable_agree`). This is a demonstration
that the mechanism structurally excludes the modeled *two-faced/forging*
``InsiderThreatAttack``, not a formal cryptographic security proof for the
microgrid setting.

No ``WorldState``/``Protocol`` import — this module is pure, substrate-free
math, exactly like ``qss_math.py``/``qds_math.py``/``qcka_math.py``.
"""
from __future__ import annotations

from typing import Any, Optional, Sequence, Tuple


def fault_tolerance_ok(n: int, f: int) -> bool:
    """Does an ``n``-party, ``f``-Byzantine-tolerant Q-BA round satisfy the
    QDS-based quantum bound ``n >= 2f+1`` (Weng et al. 2023 / Jing et al.
    2024)?

    This is **not** the classical Pease-Shostak-Lamport bound (``n >= 3f+1``)
    — it is the strictly weaker, quantum-enabled bound the cited literature
    demonstrates via QDS-authenticated detectable Byzantine agreement. For
    ``f=1`` this means ``n=3`` already suffices (the classically-impossible
    case); classically ``n=4`` would be required.
    """
    if f < 0 or n < 1:
        raise ValueError(f"need n>=1, f>=0, got n={n} f={f}")
    return n >= 2 * f + 1


def detectable_agree(
    verified_decisions: Sequence[Any], default: Any
) -> Tuple[bool, Any]:
    """The detectable-BA commit/abort decision (Fitzi et al. PODC 2002).

    ``verified_decisions`` must already be filtered to ONLY the copies whose
    QDS signature verified (callers — :class:`~quam.proto.quantum.qba.QBAAuthorizer`
    — discard unverified/tampered copies before calling this; this function
    itself does no signature checking and reads no ground-truth fields, only
    the caller-supplied decision values).

    Commit (``True``, the agreed value) iff there is **at least one** verified
    copy **and every** verified copy encodes the identical decision. Abort
    (``False``, ``default``) if zero verified copies exist (no valid proposal
    reached this party at all) or if any two verified copies disagree (the
    two-faced-proposer signature — a Byzantine proposer who signed different
    decisions to different peers). This never commits a value two honest
    parties disagree about, and never commits an unverified/forged value —
    the exact property the cited protocols rely on; it does NOT guarantee
    the honest parties always reach a decision (abort is a valid, expected
    outcome under an active Byzantine attempt).
    """
    if not verified_decisions:
        return False, default
    first = verified_decisions[0]
    for other in verified_decisions[1:]:
        if other != first:
            return False, default
    return True, first


__all__ = ["fault_tolerance_ok", "detectable_agree"]
