"""Pure math for QCKA-N=4 + conference-keyed inter-MGCC multicast.

ADDITIVE to the closed N=3 ``qcka_math`` (which it does not edit — reuse by
import): the N-party asymptotic conference-key rate (Murta Eq. 25 max-over-Bobs
form) plus the group authenticated-encryption helpers that secure a real
inter-MGCC multicast command with ONE N-party GHZ-derived conference key.
Reuses ``binary_entropy`` (``qcka_math``) and the Wegman–Carter ITS-MAC
(``qma_math``) by import — the established cores.

Physics (CITED): Murta, Grasselli, Kampermann, Bruß, "Quantum Conference Key
Agreement: A Review," arXiv:2003.10186, Eq. (25):
    r∞ = 1 − h(Q_X) − max_{1≤i≤N−1} h(Q_ABi)
verified verbatim this build pass; the N-party-GHZ single-copy result and the
>2×-vs-pairwise-mesh advantage are Pickston et al., npj Quantum Information 9,
82 (2023) = arXiv:2207.01643 (also verified verbatim).

--------------------------------------------------------------------------------
PROJECT-OWN flag (the one honest boundary; the ``kak_math.QBER_eff`` /
``qcka_math.ghz_fidelity_to_errors`` / Q-BA-FDI-mapping discipline): **no fetched
source says a conference key SECURES a power-grid multicast against forged/replayed
commands.** Murta/Pickston are about the physics and rate of conference-key
agreement, not a CPS multicast threat. So the entire "QCKA confidentiality-/
integrity-keys the inter-MGCC command flow to admit genuine and reject forged/
replayed multicasts" application is **THIS PROJECT'S OWN reasoning adapting the
cited N-party conference-key physics to this codebase's inter-MGCC multicast
threat surface — NOT a CPS-security result from the cited literature.**

Modeling abstractions (disclosed, the QMA/QSS discipline):
* **Confidentiality is modeled as a conference-key XOR keystream** (``conf_xor``),
  not a full cipher — a one-time-keystream abstraction. The admit/reject GATE is
  driven by the group-MAC (authenticity); confidentiality is the
  eavesdropping-resistance property shown at unit level.
* The per-multicast conference-key budget (bits/command) is a project-own
  accounting choice, flagged like ``qma_key_bits_required`` / ``qds_key_bits_required``.

Deliberately pure: no ``WorldState``/``Protocol``/I/O — mirrors ``qcka_math`` /
``qma_math``.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from quam.quantum.primitives.qcka_math import binary_entropy
from quam.quantum.primitives.qma_math import (
    QMA_N_BITS,
    wc_mac_tag,
    wc_mac_verify,
)

# Fresh conference-key bits consumed per authenticated multicast: the OTP for the
# group-MAC (= n). PROJECT-OWN budget (see module docstring) — the reusable
# hash key (key_x, poly) is amortized (WC-1981 "multiple authentication").
CONF_MULTICAST_KEY_BITS: int = QMA_N_BITS  # = 128


def conf_multicast_key_bits(n_bits: int = QMA_N_BITS) -> int:
    """Fresh conference-key OTP bits consumed per authenticated multicast (= n).

    PROJECT-OWN accounting choice (module docstring), mirroring
    ``qma_key_bits_required``'s "conservative modeling choice."
    """
    return int(n_bits)


def conference_key_rate_n(q_abs: Sequence[float], q_x: float) -> float:
    """N-party asymptotic conference-key rate (Murta arXiv:2003.10186 Eq. 25).

        r = 1 − h(q_x) − max_i h(q_ABi)

    ``q_abs`` = the N−1 pairwise Alice–Bob_i Z-basis QBERs; ``q_x`` = the N-party
    X-basis (GHZ parity) error. Clamped at 0 (a negative "rate" is not physical —
    no usable key), the same flooring ``conference_key_rate`` uses.

    Reduces to ``conference_key_rate(q_z, q_x)`` when all ``q_abs == q_z`` (the
    N=3 cross-check, since ``max_i`` is then vacuous). Because ``h`` is monotonic
    on ``[0, 0.5]`` (real QBERs), ``max_i h(q_ABi) = h(max_i q_ABi)`` — so a pool
    fed ``q_z = max_i q_ABi`` via the closed N=3 ``conference_key_rate`` computes
    the identical N-party rate (the reuse that avoids editing ``qcka.py``).

    **REAL measured Q's only** — NEVER the Werner ``ghz_fidelity_to_errors`` map,
    which predicts N=4 is structurally dead while the real substrate measures it
    clearly alive.
    """
    qs = [float(q) for q in q_abs]
    if not qs:
        raise ValueError("q_abs must contain at least one pairwise QBER (N >= 2)")
    return max(0.0, 1.0 - binary_entropy(float(q_x)) - max(binary_entropy(q) for q in qs))


# ---------------------------------------------------------------------------
# Group authenticated-encryption over one conference key (reuse qma_math's MAC)
# ---------------------------------------------------------------------------

def serialize_command(command: Mapping[str, Any]) -> bytes:
    """Deterministic canonical bytes for a multicast command (for the group-MAC).

    Sorted-key, separator-fixed JSON so the proposer and every receiver hash
    byte-identical inputs regardless of dict insertion order. Determinism is
    load-bearing (a MAC over non-canonical bytes would spuriously fail). Values
    are coerced via ``str`` as a last resort so any JSON-non-native field still
    serializes deterministically.
    """
    import json

    return json.dumps(
        command, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")


def conf_xor(data: bytes, keystream: bytes) -> bytes:
    """Confidentiality: XOR ``data`` with a conference-key keystream.

    **DISCLOSED ABSTRACTION** (module docstring): a one-time-keystream, not a full
    cipher — encryption and decryption are the same operation. The keystream must
    be at least as long as ``data`` (a one-time keystream must cover the plaintext;
    reuse would break confidentiality, exactly as OTP reuse does).
    """
    if len(keystream) < len(data):
        raise ValueError(
            f"keystream too short: need >= {len(data)} bytes to cover the plaintext, "
            f"got {len(keystream)}"
        )
    return bytes(d ^ k for d, k in zip(data, keystream[: len(data)]))


def group_mac_tag(
    command: Mapping[str, Any],
    key_x: bytes,
    poly: int,
    otp: bytes,
    n_bits: int = QMA_N_BITS,
) -> bytes:
    """Group-MAC (authenticity) over a multicast command, keyed by the conference key.

    REUSES ``qma_math.wc_mac_tag`` (Wegman–Carter ITS-MAC, forgery ≤ 2⁻ⁿ) over the
    canonical command bytes. ``key_x``/``poly`` = the reusable conference-hash key
    (shared by the N-party group); ``otp`` = a fresh conference-key one-time pad
    per command.
    """
    return wc_mac_tag(serialize_command(command), key_x, poly, otp, n_bits)


def group_mac_verify(
    command: Mapping[str, Any],
    tag: bytes,
    key_x: bytes,
    poly: int,
    otp: bytes,
    n_bits: int = QMA_N_BITS,
) -> bool:
    """Verify a group-MAC over a multicast command (constant-time; reuses ``qma_math``).

    Reads ONLY the receiver's own conference-key state + the payload — never any
    ground-truth attack label.
    """
    return wc_mac_verify(serialize_command(command), tag, key_x, poly, otp, n_bits)


__all__ = [
    "CONF_MULTICAST_KEY_BITS",
    "conf_multicast_key_bits",
    "conference_key_rate_n",
    "serialize_command",
    "conf_xor",
    "group_mac_tag",
    "group_mac_verify",
]
