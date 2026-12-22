"""Threat domain — attack-injection federate for QuAM v2.

Ports v1's attack campaigns (``quam_microgrid/quam/threat.py``) behind the
:class:`~quam.core.interfaces.ThreatProvider` contract, distilling v1's simpy
attack processes into analytic per-step injection:

    from quam.threats import AnalyticThreatProvider

The individual attack injectors + their configs are also exported for advanced
use / testing.
"""
from .provider import AnalyticThreatProvider
from .attacks import (
    InjectionContext,
    SpoofConfig,
    SpoofingAttack,
    ExhaustConfig,
    KeyExhaustionAttack,
    InsiderConfig,
    InsiderThreatAttack,
)

__all__ = [
    "AnalyticThreatProvider",
    "InjectionContext",
    "SpoofConfig",
    "SpoofingAttack",
    "ExhaustConfig",
    "KeyExhaustionAttack",
    "InsiderConfig",
    "InsiderThreatAttack",
]
