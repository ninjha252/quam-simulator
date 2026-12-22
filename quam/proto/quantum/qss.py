"""QSS (Quantum Secret Sharing, k-of-n threshold) — the admission-gate layer.

The design is stated
plainly, so as not to overclaim quantum-ness: the real
protocol here is **classical Shamir (k,n)-threshold secret sharing
(``quam.quantum.primitives.qss_math``) + QKD-secured share transport**. The
"quantum" contribution is the same one BB84/QKD already provides everywhere
else in QuAM — information-theoretic transport security for the shares — not
a new secret-splitting mathematics. This module wires that math into a real
admission-control decision inside :class:`~quam.defenses.provider.PolicyDefenseProvider`.

**Scope correction confirmed by direct codebase read,
carried over here rather than re-derived:**

* ``"black-start"`` does not exist anywhere in this codebase (zero grep hits)
  — dropped from scope entirely, not built as a side effect of this module.
* There is no pre-existing consensus/co-signing/quorum mechanism to "harden
  with quantum" — QSS's k-of-n gate is **wholly new** admission-control
  infrastructure. It gates the one real, already-triggerable lever
  (``forced_shed_frac``, read by ``PolicyDefenseProvider._forced_shed`` and
  actuated by both power backends) at a configurable magnitude threshold.
  ``ActionType.ISLAND_NOW`` is decoded but never consumed downstream (no
  provider reacts to it specifically) — wiring it to actually matter is a
  small, real, ADDITIVE prerequisite noted by the design but
  explicitly NOT built here; QSS gates ``forced_shed_frac`` only. This
  is a disclosed scope boundary, not a silent gap (mirrors how the T4
  PMU-localization-estimator limitation was recorded rather than papered
  over).

**A second, NEW scope note found while building this module (not anticipated
by the design, recorded honestly per this project's "surprises must be
found now" discipline):** QDS's tripartite key-pool trick (Alice's
combined key = XOR of her two real ADJACENT pairwise QKD keys with Bob and
Charlie) relies on the signer and both verifiers all being mutual neighbours
on the ``mg{i}-mg{i+1}`` chain. That trick does **not** generalize to a
general k-of-n gate over ``n>=3`` MGCCs: most pairs of MGCCs in a chain
topology are NOT link-adjacent (e.g. on a 3-node chain, ``mg0`` and ``mg2``
share no direct quantum link), so metering real, per-share QKD key
consumption for "transport to wherever the k-of-n decision is made" would
require inventing a multi-hop key-relay mechanism that does not exist in
this codebase and is out of scope. **QSS therefore treats
QKD-secured share transport as a structural/qualitative property (asserted,
per the literature, that a real deployment WOULD carry shares over
QKD-secured channels) rather than a per-tick-metered consumable resource** —
unlike QDS, this module does NOT own a ``QKDKeyPool``-style pool or drain
real key bits per share. This is disclosed here
rather than silently assumed away.

**Security property actually modeled and tested**: a single compromised
MGCC can supply at most its OWN genuine Shamir share (an insider knows its
own honestly-provisioned share; it cannot fabricate another honest party's
share since it never received the QKD-secured material for it). This is
insufficient for ``k>=2`` reconstruction, so :meth:`QSSAuthorizer.verify_cosigned`
rejects it regardless of how plausible the requested ``forced_shed_frac``
looks — closing a gap none of the per-message defenses address
(plausibility/signature/rate-limiting all judge ONE message at a time, with
no multi-party concept at all).

No ground-truth peeking: :meth:`QSSAuthorizer.verify_cosigned` reads ONLY the
submitted share dict + its own genuine (deterministically-derived, QKD-style
provisioned) share state — never ``msg.is_attack``/``attack_label`` or any
other oracle field.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import random

from ...quantum.primitives.qss_math import DEFAULT_PRIME, shamir_reconstruct, shamir_split


@dataclass
class QSSAuthorizer:
    """k-of-n Shamir co-signing gate for catastrophic commands.

    Owns the REAL ground-truth share state for every tracked MGCC (derived
    once per request, deterministically, from the scenario RNG — mirrors how
    a real deployment would provision each party's share once per
    authorization request over a QKD-secured channel and then have it
    presented back for reconstruction).

    ``genuine_shares_for(request_id)`` lazily materializes a FRESH secret +
    its (k,n) Shamir split the first time a given ``request_id`` is seen,
    then caches it — binding freshness per-request (mirrors QDS signing a
    fresh per-message document, and this codebase's existing nonce/replay
    discipline in ``SignatureTracker``) rather than reusing one static
    secret indefinitely, which would let a single successful reconstruction
    be replayed to authorize a later, different request.
    """

    mgccs: List[str]
    k: int
    n: int
    prime: int = DEFAULT_PRIME

    _rng: Optional[random.Random] = None
    _cache: Dict[Any, Tuple[int, Dict[str, int]]] = field(default_factory=dict)
    _mgcc_to_x: Dict[str, int] = field(default_factory=dict, repr=False)

    stats: Dict[str, int] = field(default_factory=lambda: {
        "authorize_attempts": 0,
        "authorize_ok": 0,
        "authorize_failed_insufficient_shares": 0,
        "authorize_failed_reconstruction_mismatch": 0,
    })

    def __post_init__(self) -> None:
        if not (1 <= self.k <= self.n):
            raise ValueError(f"need 1 <= k <= n, got k={self.k} n={self.n}")
        if len(self.mgccs) != self.n:
            raise ValueError(
                f"mgccs list length {len(self.mgccs)} != n={self.n} ({self.mgccs!r})"
            )
        if len(set(self.mgccs)) != len(self.mgccs):
            raise ValueError(f"mgccs must be distinct, got {self.mgccs!r}")
        # x=0 is reserved for the secret itself (standard Shamir convention,
        # never handed out as a share) -- party i gets x=i+1.
        self._mgcc_to_x = {mgcc: i + 1 for i, mgcc in enumerate(self.mgccs)}

    def setup_keys(self, rng: random.Random) -> None:
        """Provision the deterministic RNG stream request secrets are drawn from.

        Deterministic given ``rng``: two same-seed runs that see the same
        sequence of ``request_id``\\ s (guaranteed, since the whole
        simulation is itself deterministic per-seed) draw bit-identical
        secrets/shares.
        """
        self._rng = rng
        self._cache = {}

    def genuine_shares_for(self, request_id: Any) -> Dict[str, int]:
        """The genuine ``{mgcc_id: share_value}`` for ``request_id`` (lazily created).

        Models "each honest MGCC already holds its own share, delivered
        out-of-band over a QKD-secured channel before this request was
        made" — callers (real co-signers) are assumed to already know their
        own genuine value; this method is QSSAuthorizer's OWN ground-truth
        bookkeeping (analogous to a trusted dealer's record), not something
        a real verifier reads directly — :meth:`verify_cosigned` is the only
        entry point driven by externally-submitted data.
        """
        entry = self._cache.get(request_id)
        if entry is None:
            if self._rng is None:
                raise RuntimeError(
                    "QSSAuthorizer.setup_keys() must be called before genuine_shares_for()"
                )
            secret = self._rng.randrange(0, self.prime)
            split_rng = random.Random(self._rng.getrandbits(32))
            raw = shamir_split(secret, self.k, self.n, self.prime, split_rng)
            by_mgcc = {mgcc: raw[x] for mgcc, x in self._mgcc_to_x.items()}
            entry = (secret, by_mgcc)
            self._cache[request_id] = entry
        return dict(entry[1])

    def verify_cosigned(
        self, request_id: Any, submitted_shares: Optional[Dict[str, Any]]
    ) -> bool:
        """Does ``submitted_shares`` carry >= ``k`` genuine, distinct co-signer shares?

        Reads ONLY ``submitted_shares`` (what a real message/intent would
        carry) + this authorizer's own genuine share state. A submitted
        value counts only if it EXACTLY matches the real value the named
        MGCC actually holds — a forger who does not control that MGCC's
        QKD-provisioned material cannot guess it (the field is drawn
        uniformly from ``[0, prime)``, ``prime`` a 61-bit Mersenne prime).
        On >= k matching shares, performs a full Lagrange reconstruction as
        a redundant correctness check against the authorizer's own stored
        secret (belt-and-suspenders: catches any internal inconsistency,
        never silently accepts a partial/wrong value).
        """
        self.stats["authorize_attempts"] += 1
        if not submitted_shares or not isinstance(submitted_shares, dict):
            self.stats["authorize_failed_insufficient_shares"] += 1
            return False

        genuine = self.genuine_shares_for(request_id)
        matching: Dict[int, int] = {}
        for mgcc, value in submitted_shares.items():
            mgcc = str(mgcc)
            if mgcc not in genuine:
                continue
            try:
                value_int = int(value)
            except (TypeError, ValueError):
                continue
            if value_int == genuine[mgcc]:
                matching[self._mgcc_to_x[mgcc]] = value_int

        if len(matching) < self.k:
            self.stats["authorize_failed_insufficient_shares"] += 1
            return False

        secret, _ = self._cache[request_id]
        reconstructed = shamir_reconstruct(matching, self.k, self.prime)
        if reconstructed != secret:
            # Should be unreachable given exact-match filtering above; kept
            # as a hard-failure guard per the design's "must NOT silently
            # return a wrong/partial value" contract (qss_math.py docstring).
            self.stats["authorize_failed_reconstruction_mismatch"] += 1
            return False

        self.stats["authorize_ok"] += 1
        return True


__all__ = ["QSSAuthorizer"]
