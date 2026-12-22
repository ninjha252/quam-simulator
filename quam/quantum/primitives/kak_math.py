"""Pure math for the KAK Three-Stage keyless quantum protocol.

Ported from v1's ``KAKThreeStage`` (``quam_microgrid/quam/quantum_protocols.py``
lines 510-609), verified against the design notes, which
read BOTH source papers full-text before writing this module's constants:

* Kak, S., "A Three-Stage Quantum Cryptography Protocol," arXiv:quant-ph/0503027
  (2005; *Foundations of Physics Letters* 19, 293 (2006)). The original protocol:
  Alice and Bob exchange a qubit through 3 passes using commuting rotation
  operators ``U_A = R(theta)``, ``U_B = R(phi)`` (``U_A U_B = U_B U_A``):
  ``X -> U_A(X) -> U_B U_A(X) -> U_A^-1[...] = U_B(X) -> U_B^-1[...] = X``.
  **Read in full: this paper contains NO QBER formula and NO numeric security
  threshold.** Security is argued purely qualitatively (parity bits and/or a
  pre-agreed hashed bit sequence catch a substituted qubit) — a content-check
  mechanism, not a statistical QBER bound.

* Thapliyal, K., Pathak, A., "Kak's three-stage protocol of secure quantum
  communication revisited: hitherto unknown strengths and weaknesses of the
  protocol," *Quantum Information Processing* 17, 229 (2018), arXiv:1803.02157.
  **This is the correct citation for the 2018 re-analysis — NOT "Tsai et al."**
  (an error present in earlier planning notes, corrected here). Read in full.
  Its ACTUAL finding (verbatim, §6 Conclusion): "Kak-type protocols properly
  works only under CR [collective-rotation] noise. It fails under CD [collective
  dephasing] (unless decoherence free subspace is used), AD [amplitude damping]
  and PD [phase damping] noise models." This is narrower than v1's docstring
  claim ("secure under dephasing/depolarizing... NOT amplitude damping") — v1's
  "dephasing"/"depolarizing" are NOT the same channels as the paper's
  "collective dephasing" (a correlated multi-qubit noise model), and the paper
  ALSO excludes phase damping, which v1's docstring omitted. This module's
  ``COMPATIBLE_NOISE_MODELS`` gate is kept as v1's OWN historical choice (see
  below) but must never be described as literature-verified.

**Neither paper contains a QBER formula or a numeric viability threshold.**
``compute_effective_qber`` (the ``1 - (1-q)**3`` formula) and
``MAX_SINGLE_PASS_QBER`` (3.8%) below are THIS PROJECT'S OWN derived
approximation (v1's original modeling choice, carried forward): each of the 3
channel passes is treated as an independent Bernoulli error event at rate
``q``, and 3.8% is simply the ``q`` that solves ``1-(1-q)**3 = 0.11`` (the
same 11% BB84-abort convention already used elsewhere in v2, e.g.
``quam.quantum.analytic.secret_fraction_bb84``'s zero-crossing and
``QuantumLinkHealth.abort_qber``). Cite these as "this project's derived
default," never as "per Kak 2005" or "per Thapliyal & Pathak 2018."

This module is deliberately pure: no ``WorldState``, no ``Protocol``, no I/O,
no RNG — independently unit-testable, mirroring how ``quam.power.estimator``'s
WLS math is kept separate from its provider glue (and how
``quam.quantum.primitives.qds_math`` keeps the OTUH-QDS math separate too).
"""
from __future__ import annotations

from typing import Any, Dict, Tuple

# ---------------------------------------------------------------------------
# Constants — all flagged per the module docstring above
# ---------------------------------------------------------------------------

#: Maximum single-pass QBER for KAK to be attempted keylessly. THIS PROJECT'S
#: OWN derived default (v1's original choice, carried forward) — the q that
#: solves ``1-(1-q)**3 = 0.11`` (v2's existing 11% BB84-abort convention), NOT
#: a number from either Kak 2005 or Thapliyal & Pathak 2018 (neither states a
#: QBER threshold at all — see module docstring).
MAX_SINGLE_PASS_QBER: float = 0.038

#: Noise models KAK is considered viable under. This is v1's OWN historical
#: choice (``dephasing``/``generic``/``depolarizing``, v2's
#: ``quam.quantum.analytic.NoiseModel`` vocabulary), kept as a chosen default
#: because it is at least directionally consistent with "KAK needs low,
#: well-behaved noise, not amplitude-damping-dominated real fiber loss" — but
#: it is NOT the same taxonomy Thapliyal & Pathak 2018 actually studied
#: (collective-rotation / collective-dephasing / amplitude-damping / phase-
#: damping), and must not be presented as literature-verified.
COMPATIBLE_NOISE_MODELS: Tuple[str, ...] = ("dephasing", "generic", "depolarizing")

#: Latency multiplier for a KAK transmission vs. a single-pass classical send
#: (3 channel passes). Verbatim from v1's ``compute_transmission_cost``.
KAK_EXTRA_LATENCY_FACTOR: float = 3.0

#: Fallback key-bit estimate components (v1's ``_estimate_key_bits``): a
#: 256-bit auth tag + a 64-bit nonce, plus 8 bits per message byte for
#: symmetric encryption of the payload itself. v1's own chosen estimate, not
#: independently cited.
_FALLBACK_AUTH_TAG_BITS: int = 256
_FALLBACK_NONCE_BITS: int = 64


def _clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


def compute_effective_qber(single_pass_qber: float) -> float:
    """Effective QBER after KAK's 3 channel passes: ``1 - (1-q)**3``.

    THIS PROJECT'S OWN derived approximation (independent-per-pass Bernoulli-
    error model), NOT a formula from either Kak 2005 or Thapliyal & Pathak
    2018 — see module docstring. Clamped to ``[0, 0.5]`` (v2's standard QBER
    range, matching ``quam.quantum.analytic.clamp`` usage elsewhere).
    """
    q = _clamp(float(single_pass_qber), 0.0, 0.5)
    q_eff = 1.0 - (1.0 - q) ** 3
    return _clamp(q_eff, 0.0, 0.5)


def is_channel_compatible(
    qber: float,
    noise_model: str,
    max_single_pass_qber: float = MAX_SINGLE_PASS_QBER,
) -> Tuple[bool, str]:
    """Whether KAK can be attempted keylessly on this link, this tick.

    Mirrors v1 ``KAKThreeStage.is_channel_compatible`` exactly: checks the
    noise model is in the (v1-chosen, see module docstring)
    ``COMPATIBLE_NOISE_MODELS`` set AND the single-pass ``qber`` is at or
    below ``max_single_pass_qber``. Returns ``(is_compatible, reason)``.
    """
    nm = str(noise_model).lower()
    if nm not in COMPATIBLE_NOISE_MODELS:
        return False, f"noise_model_incompatible:{nm}"
    if float(qber) > float(max_single_pass_qber):
        return False, f"qber_too_high:{float(qber):.4f}_max:{float(max_single_pass_qber)}"
    return True, "compatible"


def compute_transmission_cost(message_bits: int) -> Dict[str, Any]:
    """Resource cost of a KAK transmission. Verbatim from v1: zero key bits.

    ``key_bits_consumed`` is a literal structural ``0`` (KAK's whole point),
    not a computed quantity — matching v1's own code, where this was always a
    constant, never derived from any pool/consumption state.
    """
    mb = max(0, int(message_bits))
    return {
        "channel_passes": 3,
        "qubits_per_pass": mb,
        "total_qubits": mb * 3,
        "key_bits_consumed": 0,
        "extra_latency_factor": KAK_EXTRA_LATENCY_FACTOR,
    }


def estimate_fallback_key_bits(size_bytes: int) -> int:
    """Key bits a fallback (classical/BB84-keyed) transmission would need.

    Verbatim from v1 ``QuantumTLS._estimate_key_bits``: 256-bit auth tag + 64-
    bit nonce + 8 bits per message byte (full-message symmetric encryption
    estimate). v1's own chosen accounting, not independently cited.
    """
    sb = max(0, int(size_bytes))
    return _FALLBACK_AUTH_TAG_BITS + _FALLBACK_NONCE_BITS + sb * 8


__all__ = [
    "MAX_SINGLE_PASS_QBER",
    "COMPATIBLE_NOISE_MODELS",
    "KAK_EXTRA_LATENCY_FACTOR",
    "compute_effective_qber",
    "is_channel_compatible",
    "compute_transmission_cost",
    "estimate_fallback_key_bits",
]
