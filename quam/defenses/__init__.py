"""Defense domain — classical policy gate + quantum-aware degraded mode.

The package ships the policy/admission gate ported from v1
``quam_microgrid/quam/threat.py`` (defense half) plus the integrity-KPI
accounting from v1 ``metrics.py``. :class:`PolicyDefenseProvider` is the
:class:`~quam.core.interfaces.DefenseProvider` federate; the genuine quantum
primitives (QKD-bound control tokens, QAN/QAB) arrive in later stages behind the
same interface.
"""
from .provider import PolicyDefenseProvider
from .gates import (
    AdmissionGate,
    CrossNodeCorrelator,
    GateConfig,
    IntrusionDetector,
    PerSourceRateLimiter,
    PlausibilityChecker,
    PolicyGate,
    QuarantineManager,
    SignatureTracker,
    SourceRateLimiter,
)
from .config import (
    DEGRADED_THRESHOLD_PRESETS,
    KNOWN_STRATEGIES,
    get_defense_config,
    get_degraded_threshold,
)
from .kpi import IntegrityTally, summarize_integrity

__all__ = [
    "PolicyDefenseProvider",
    "PolicyGate",
    "AdmissionGate",
    "GateConfig",
    "IntrusionDetector",
    "SignatureTracker",
    "PerSourceRateLimiter",
    "SourceRateLimiter",
    "PlausibilityChecker",
    "CrossNodeCorrelator",
    "QuarantineManager",
    "get_defense_config",
    "get_degraded_threshold",
    "DEGRADED_THRESHOLD_PRESETS",
    "KNOWN_STRATEGIES",
    "IntegrityTally",
    "summarize_integrity",
]
