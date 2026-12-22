"""QKD protocol family — secret-key-fraction, error thresholds, and sifting per protocol.

The base analytic quantum layer modelled a single protocol (BB84, Shor-Preskill). This
module adds a **family of QKD protocols** so a scenario can select the key-distribution
protocol (``params["qkd_protocol"]``) and study how the choice affects the microgrid's
secure-key supply, error tolerance, and resilience. It is a **simulator-level abstraction**
(like the rest of the analytic quantum layer), calibrated to each protocol's *cited* error
threshold and sifting efficiency — not a full per-protocol security proof.

Protocols
---------
* **BB84** (Bennett-Brassard 1984; Shor-Preskill security PRL 85:441, 2000) — 4 states, 2
  bases, sift 1/2, one-way tolerable QBER ~11%. The default; its secret fraction is the
  EXISTING ``analytic.secret_fraction_bb84`` verbatim, so ``qkd_protocol="bb84"`` (or
  unset) is byte-identical to the prior model.
* **Six-state** (Bruß PRL 81:3018, 1998; Lo, QIC 1:81, 2001) — 6 states, 3 bases, sift 1/3.
  The extra basis gives more channel information, so it tolerates a HIGHER QBER (~12.6%)
  than BB84, at a lower sifting yield.
* **B92** (Bennett PRL 68:3121, 1992; Tamaki-Koashi-Imoto PRL 90:167904, 2003) — 2
  non-orthogonal states; simplest source but loss-sensitive and a LOWER tolerable QBER
  (~6.5%), lower sifting.
* **E91** (Ekert PRL 67:661, 1991) — entanglement-based; security from a CHSH/Bell
  violation rather than prepare-measure. QBER-equivalent to BB84 (~11%), source-independent
  (a measurement-device / source-trust advantage). Exposes the CHSH witness S=2√2(1-2q).
* **SARG04** (Scarani-Acin-Ribordy-Gisin PRL 92:057901, 2004) — BB84's 4 states with a
  different sifting; more robust to photon-number-splitting on weak-coherent sources (sift
  1/4, tolerable QBER ~10%).
* **COW — Coherent One-Way** (Gisin-Ribordy-Stucki 2004; Stucki et al. APL 87:194108, 2005;
  Branciard et al. NJP 10:013031, 2008) — a distributed-phase-reference protocol; robust to
  channel loss (distance) and to PNS, security from coherence (visibility) monitoring.

Cited vs project-own: the error THRESHOLDS and SIFTING efficiencies are the cited
protocol values. The secret-fraction CURVE for non-BB84 protocols reuses the BB84
Shor-Preskill shape, QBER-calibrated to cross zero at each protocol's cited threshold and
scaled by its sifting yield — a PROJECT-OWN simulator abstraction (flagged), consistent
with the analytic layer's stated modelling level. BB84 is the exact prior function.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

from quam.quantum.analytic import FiniteKeyParameters, clamp, secret_fraction_bb84


class QKDProtocol(str, Enum):
    BB84 = "bb84"
    SIX_STATE = "six_state"
    B92 = "b92"
    E91 = "e91"
    SARG04 = "sarg04"
    COW = "cow"


def _compute_bb84_zero_qber() -> float:
    """The QBER at which the EXISTING BB84 secret-fraction curve reaches zero (bisection).

    Non-BB84 protocols reuse that curve, QBER-scaled so their zero-crossing lands on their
    cited threshold, so this anchor must match ``secret_fraction_bb84`` exactly (rather than
    a hardcode that could drift from its reconciliation-efficiency constant).
    """
    lo, hi = 0.0, 0.25
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if secret_fraction_bb84(mid) > 0.0:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


# The BB84 curve's zero-crossing (~0.098 for the default f_EC=1.16), computed once.
_BB84_ZERO_QBER: float = _compute_bb84_zero_qber()


@dataclass(frozen=True)
class ProtocolSpec:
    """Cited per-protocol parameters + a project-own descriptor for the paper's comparison.

    ``executable``: an OPTIONAL executable-protocol
    definition for the SeQUeNCe substrate. When present, selecting this protocol on
    a ``quantum_pm_link`` runs THIS definition on the live substrate (real photons
    prepared/measured/sifted) instead of resolving a worker built-in by name. The
    shape is exactly the worker's ``pm_protocols[link]`` wire definition, e.g.
    ``{"kind": "import", "module": "my_qkd", "attr": "build_spec",
    "sys_path": ["/abs/dir"]}``. ``None`` -> analytic-curve-only (the
    prior behaviour) OR, for the substrate built-ins whose keys the worker already
    resolves by name (bb84/b92/six_state/sarg04), the provider sends
    ``{"kind": "declarative", "name": key}`` as before. Keeping this on
    ``ProtocolSpec`` makes ``register_protocol`` the SINGLE user-facing entry point
    for BOTH the parametric (analytic-curve) and the executable layer, rather than
    two separate, confusable seams.
    """
    key: str
    display: str
    abort_qber: float          # cited one-way tolerable QBER (the link-abort threshold)
    sifting_efficiency: float  # cited fraction of detections that survive sifting
    family: str
    pns_robust: bool           # robust to photon-number-splitting on weak-coherent sources?
    distance_class: str        # "standard" | "loss-sensitive" | "distance-robust"
    citation: str
    executable: Optional[Dict[str, Any]] = None   # optional SeQUeNCe-substrate definition


_SPECS: Dict[QKDProtocol, ProtocolSpec] = {
    QKDProtocol.BB84: ProtocolSpec(
        "bb84", "BB84", 0.110, 0.500, "prepare-measure (4-state, 2-basis)",
        False, "standard", "Bennett-Brassard 1984; Shor-Preskill 2000"),
    QKDProtocol.SIX_STATE: ProtocolSpec(
        "six_state", "Six-state", 0.126, 1.0 / 3.0, "prepare-measure (6-state, 3-basis)",
        False, "standard", "Bruss 1998; Lo 2001"),
    QKDProtocol.B92: ProtocolSpec(
        "b92", "B92", 0.065, 0.250, "prepare-measure (2 non-orthogonal states)",
        False, "loss-sensitive", "Bennett 1992; Tamaki-Koashi-Imoto 2003"),
    QKDProtocol.E91: ProtocolSpec(
        "e91", "E91", 0.110, 0.500, "entanglement (CHSH/Bell)",
        True, "standard", "Ekert 1991"),
    QKDProtocol.SARG04: ProtocolSpec(
        "sarg04", "SARG04", 0.100, 0.250, "prepare-measure (4-state, SARG sifting)",
        True, "standard", "Scarani-Acin-Ribordy-Gisin 2004"),
    QKDProtocol.COW: ProtocolSpec(
        "cow", "COW", 0.100, 0.500, "distributed-phase-reference (coherent one-way)",
        True, "distance-robust", "Gisin-Ribordy-Stucki 2004; Stucki 2005; Branciard 2008"),
}


# ---------------------------------------------------------------------------
# User-registered protocols (the extension seam)
# ---------------------------------------------------------------------------
# The six protocols above are the cited built-ins. A user studying their own key-
# distribution scheme registers a :class:`ProtocolSpec` here and selects it with
# ``params["qkd_protocol"]``, exactly like a built-in. Its secret-key curve reuses
# the same calibrated Shor-Preskill shape the non-BB84 built-ins use -- scaled to
# the registered ``abort_qber`` and ``sifting_efficiency`` -- which is the honest
# modelling level of this layer, not a per-protocol security proof.
#
# Two layers, ONE entry point. ``register_protocol``
# is the single user-facing seam for BOTH:
#   * the PARAMETRIC (analytic-curve) layer -- ``abort_qber`` + ``sifting_efficiency``
#     feed ``protocol_secret_fraction`` in the analytic backend; and
#   * the EXECUTABLE layer -- an OPTIONAL ``ProtocolSpec.executable`` definition that
#     the SeQUeNCe substrate RUNS for real when the protocol is selected on a
#     ``quantum_pm_link`` (photons prepared/measured/sifted, real measured QBER).
# A registration may carry either or both. ``executable_definition(key)`` (below) is
# what the SeQUeNCe provider consults; it returns ``None`` for analytic-curve-only
# protocols and for the substrate built-ins the worker already resolves by name.
#
# This dict is EMPTY unless a user registers something, so every built-in path
# below is unchanged.
_CUSTOM: Dict[str, ProtocolSpec] = {}


def register_protocol(spec: ProtocolSpec, *, override: bool = False) -> ProtocolSpec:
    """Register a user-defined QKD protocol under ``spec.key``.

    Raises if the key collides with a built-in, or with an existing registration
    unless ``override=True``.
    """
    key = str(spec.key).strip().lower()
    if key in {s.key for s in _SPECS.values()}:
        raise ValueError(
            f"{key!r} is a built-in QKD protocol; pick another key "
            f"(built-ins: {', '.join(sorted(s.key for s in _SPECS.values()))})"
        )
    if key in _CUSTOM and not override:
        raise ValueError(f"QKD protocol {key!r} is already registered; pass override=True to replace it")
    if not 0.0 < spec.abort_qber < 0.5:
        raise ValueError(f"{key!r}: abort_qber must be in (0, 0.5), got {spec.abort_qber}")
    if not 0.0 < spec.sifting_efficiency <= 1.0:
        raise ValueError(f"{key!r}: sifting_efficiency must be in (0, 1], got {spec.sifting_efficiency}")
    _CUSTOM[key] = spec
    return spec


def unregister_protocol(key: str) -> None:
    """Remove a user-registered protocol (no-op if absent). Built-ins cannot be removed."""
    _CUSTOM.pop(str(key).strip().lower(), None)


def custom_protocols() -> Dict[str, ProtocolSpec]:
    """The currently registered user-defined protocols, by key."""
    return dict(_CUSTOM)


def resolve_protocol(value):
    """Coerce a scenario value to a :class:`QKDProtocol`, a registered custom key, or BB84.

    Built-in resolution is unchanged: a ``QKDProtocol``, a matching name (case-
    tolerant) or ``None`` behave exactly as before. A string that names a
    user-registered protocol now resolves to that key instead of silently falling
    back to BB84.
    """
    if isinstance(value, QKDProtocol):
        return value
    if value is None:
        return QKDProtocol.BB84
    name = str(value).strip().lower()
    try:
        return QKDProtocol(name)
    except ValueError:
        return name if name in _CUSTOM else QKDProtocol.BB84


def protocol_key(value) -> str:
    """The stable string key for a protocol value (built-in or registered)."""
    proto = resolve_protocol(value)
    return proto.value if isinstance(proto, QKDProtocol) else str(proto)


def protocol_spec(protocol) -> ProtocolSpec:
    proto = resolve_protocol(protocol)
    if isinstance(proto, QKDProtocol):
        return _SPECS[proto]
    return _CUSTOM[proto]


def executable_definition(protocol) -> Optional[Dict[str, Any]]:
    """The SeQUeNCe-substrate executable definition registered for ``protocol``, or ``None``.

    Reconciles the two seams: a user who wants their OWN protocol to
    RUN on the substrate registers it via :func:`register_protocol` with an
    ``executable`` payload, then selects it on a ``quantum_pm_link`` by key -- and the
    provider sends this payload to the worker instead of a bare declarative name.

    Returns ``None`` (so the provider falls back to ``{"kind": "declarative",
    "name": key}``) for:
      * the substrate built-ins the worker resolves by name (bb84/b92/six_state/sarg04),
      * any analytic-curve-only registration (no ``executable`` supplied),
      * an unknown/unresolvable value.
    """
    try:
        spec = protocol_spec(protocol)
    except Exception:
        return None
    return dict(spec.executable) if spec.executable else None


def protocol_abort_qber(protocol) -> float:
    """The cited one-way tolerable QBER (link-abort threshold) for the protocol."""
    return protocol_spec(protocol).abort_qber


def protocol_secret_fraction(
    protocol,
    qber: float,
    finite_key_params: Optional[FiniteKeyParameters] = None,
) -> float:
    """Secret-key fraction r(qber) for the selected protocol.

    BB84 returns the exact prior ``secret_fraction_bb84`` (byte-identical). Each non-BB84
    protocol reuses that Shor-Preskill curve, QBER-scaled so its zero-crossing lands on the
    protocol's cited ``abort_qber``, and multiplied by the protocol's sifting yield relative
    to BB84 (so both the error-tolerance AND the raw-yield differences show up in the key
    rate). A simulator abstraction (see module docstring), not a per-protocol proof.
    """
    proto = resolve_protocol(protocol)
    # BB84 and E91 are QBER-equivalent (same 11% threshold, same 1/2 sifting) — E91's
    # distinction is its entanglement/CHSH security basis (source-independence), exposed via
    # chsh_witness(), NOT its key rate — so both use the exact prior BB84 curve.
    if proto in (QKDProtocol.BB84, QKDProtocol.E91):
        return secret_fraction_bb84(qber, finite_key_params)

    spec = protocol_spec(proto)
    q = clamp(qber, 0.0, 0.5)
    # Scale QBER so the BB84 curve's zero-crossing (_BB84_ZERO_QBER) maps onto this
    # protocol's cited threshold: at q == abort_qber, q_scaled == _BB84_ZERO_QBER -> r == 0.
    q_scaled = q * (_BB84_ZERO_QBER / max(spec.abort_qber, 1e-6))
    base = secret_fraction_bb84(q_scaled, finite_key_params)
    # Relative raw-yield: this protocol's sifting efficiency vs BB84's (0.5).
    relative_sifting = spec.sifting_efficiency / _SPECS[QKDProtocol.BB84].sifting_efficiency
    return max(0.0, relative_sifting * base)


def chsh_witness(qber: float) -> float:
    """E91 CHSH parameter S = 2*sqrt(2)*(1 - 2*QBER); S>2 certifies the Bell violation."""
    import math
    return 2.0 * math.sqrt(2.0) * (1.0 - 2.0 * clamp(qber, 0.0, 0.5))


def protocol_table() -> Dict[str, Dict[str, object]]:
    """Machine-readable comparison table (for the paper's protocol-comparison figure)."""
    out: Dict[str, Dict[str, object]] = {}
    for spec in list(_SPECS.values()) + list(_CUSTOM.values()):
        out[spec.key] = {
            "display": spec.display,
            "abort_qber": spec.abort_qber,
            "sifting_efficiency": round(spec.sifting_efficiency, 4),
            "family": spec.family,
            "pns_robust": spec.pns_robust,
            "distance_class": spec.distance_class,
            "citation": spec.citation,
        }
    return out


__all__ = [
    "QKDProtocol", "ProtocolSpec", "resolve_protocol", "protocol_key", "protocol_spec",
    "protocol_abort_qber", "protocol_secret_fraction", "chsh_witness", "protocol_table",
    "register_protocol", "unregister_protocol", "custom_protocols",
]
