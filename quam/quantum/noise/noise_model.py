"""``NoiseModel`` -- a channel's declared physical noise, distance-composed.

Pure numpy (imports only :mod:`kraus`), so it is importable in either
interpreter. The SeQUeNCe-dependent installation lives in
:mod:`quam.quantum.noise.noisy_channel`.

A ``NoiseModel`` holds per-mechanism strengths and, on demand, assembles the
composed Kraus set for a given fibre length. Two composition modes:

  * ``per_km=True``  -> strengths are per-km rates, composed to the link length
    by the serial-composition laws below.
  * ``per_km=False`` -> strengths are end-to-end and used as-is.

Design invariants that let M2-M4 slot in without reshaping this class:

  * Mechanism names are validated at construction (unknown names raise), so a
    typo in a scenario config fails loudly rather than silently doing nothing.
  * The assembled Kraus set is asserted CPTP at build time.
  * Composition order is fixed (``kraus.MECHANISM_ORDER``), never the config
    dict's insertion order, so the physics cannot be reordered by a config edit.
  * Per-length Kraus sets are cached, so a channel that transmits many photons
    at one distance assembles the operators once.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import kraus as _kraus


def compose_over_km(mechanism: str, per_km_rate: float, km: float) -> float:
    """End-to-end strength of ``km`` serial copies of a per-km channel.

    Derived (and validated):

      * bit/phase flip:  ``p(L) = (1 - (1 - 2r)^L) / 2``  (flip probabilities
        combine like a two-state Markov chain, saturating at 1/2).
      * amplitude/phase damping and depolarizing:  ``1 - s(L) = (1 - r)^L``
        (the "survival" of coherence/population is multiplicative per km).
    """
    r = float(per_km_rate)
    L = float(km)
    if r <= 0.0 or L <= 0.0:
        return 0.0
    if mechanism in ("bit_flip", "phase_flip"):
        return 0.5 * (1.0 - (1.0 - 2.0 * r) ** L)
    return 1.0 - (1.0 - r) ** L


class NoiseModel:
    """Immutable description of a quantum channel's physical noise mechanisms."""

    __slots__ = ("strengths", "per_km", "_kraus_cache")

    def __init__(self, strengths: Optional[Dict[str, float]] = None,
                 per_km: bool = True):
        strengths = dict(strengths or {})
        unknown = set(strengths) - set(_kraus.MECHANISM_ORDER)
        if unknown:
            raise ValueError(
                f"unknown noise mechanism(s): {sorted(unknown)}; "
                f"valid mechanisms are {list(_kraus.MECHANISM_ORDER)}")
        # Drop non-positive strengths so ``is_active`` and the Kraus assembly
        # both treat "explicit zero" and "absent" identically (a genuine no-op).
        self.strengths: Dict[str, float] = {
            k: float(v) for k, v in strengths.items() if float(v) > 0.0
        }
        self.per_km: bool = bool(per_km)
        self._kraus_cache: Dict[float, Optional[List[Any]]] = {}

    # -- construction from the wire/scenario spec ---------------
    @classmethod
    def from_spec(cls, spec: Optional[Dict[str, Any]]) -> Optional["NoiseModel"]:
        """Build from ``{"per_km": bool, "mechanisms": {name: strength}}``.

        Returns ``None`` for an absent/empty/inactive spec so the caller's
        "no model -> stock behaviour, byte-identical" path is the default.
        This is the shape the worker forwards per link and the shape M2 will
        populate from a scenario parameter.
        """
        if not spec:
            return None
        mechanisms = spec.get("mechanisms", spec) or {}
        per_km = bool(spec.get("per_km", True))
        model = cls(mechanisms, per_km=per_km)
        return model if model.is_active() else None

    def is_active(self) -> bool:
        return bool(self.strengths)

    def effective(self, km: float) -> Dict[str, float]:
        """The end-to-end strength of each mechanism for a link of length ``km``."""
        if not self.per_km:
            return dict(self.strengths)
        return {m: compose_over_km(m, r, km) for m, r in self.strengths.items()}

    def kraus_for(self, km: float) -> Optional[List[Any]]:
        """Composed Kraus set for a ``km``-long link (cached per distance).

        Assembled in ``MECHANISM_ORDER`` and asserted CPTP. Returns ``None`` when
        no mechanism has a positive effective strength (a genuine no-op).
        """
        key = float(km)
        if key in self._kraus_cache:
            return self._kraus_cache[key]
        eff = self.effective(key)
        sets = []
        for name in _kraus.MECHANISM_ORDER:
            v = eff.get(name, 0.0)
            if v > 0.0:
                sets.append(_kraus.MECHANISMS[name](v))
        kr = _kraus.compose_kraus(sets) if sets else None
        if kr is not None:
            dev, ok = _kraus.check_completeness(kr)
            assert ok, (
                f"assembled noise model is not trace-preserving "
                f"(max completeness deviation {dev:.2e} at {key} km)")
        self._kraus_cache[key] = kr
        return kr

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        unit = "per_km" if self.per_km else "end_to_end"
        return f"NoiseModel({self.strengths}, {unit})"
