"""QuAM v2 privacy subpackage — Quantum Anonymous Notification (QAN).

A clean, dependency-light port of the v1 QAN cover-traffic + traffic-analysis
deanonymization subsystem (from ``quam_microgrid/quam/threat.py`` and
``metrics.py``). It is delivered as a **library** (there is no ``PrivacyProvider``
ABC in the v2 contract); a comms-layer ``Provider`` wrapper is deferred to
where real ``(src, dst) -> link`` routing lives.

Typical use::

    from quam.privacy import (
        QANConfig, QANOrchestrator, CoverTrafficTracker,
        TrafficAnalyzer, AttackerObservationConfig, ObservationScope,
        DeanonReport,
    )

    tracker = CoverTrafficTracker()
    analyzer = TrafficAnalyzer(
        sender_candidates=nodes,
        observation_cfg=AttackerObservationConfig(scope=ObservationScope.GLOBAL),
    )
    orch = QANOrchestrator(rng, QANConfig(), msg_id_fn, emit_fn,
                           cover_tracker=tracker, analyzer=analyzer)
    spec = orch.schedule_event(true_sender="mg2", candidates=nodes,
                               receiver="mg0", t_event_s=100)
    analyzer.arm_event(spec)
    result = analyzer.infer_sender()    # posterior, top1, calibration confidences
"""
from __future__ import annotations

from .observation import (
    Observation,
    ObservationScope,
    AttackerObservationConfig,
)
from .inference import (
    clamp,
    softmax,
    entropy_bits,
    QANEventSpec,
    TrafficAnalyzer,
)
from .cover import CoverTrafficTracker
from .orchestrator import QANConfig, QANOrchestrator
from .metrics import DeanonRecord, DeanonReport
from .provider import PrivacyProvider, PrivacyObserverProvider

__all__ = [
    # observability model
    "Observation",
    "ObservationScope",
    "AttackerObservationConfig",
    # inference
    "clamp",
    "softmax",
    "entropy_bits",
    "QANEventSpec",
    "TrafficAnalyzer",
    # cover traffic
    "CoverTrafficTracker",
    # orchestration
    "QANConfig",
    "QANOrchestrator",
    # metrics
    "DeanonRecord",
    "DeanonReport",
    # provider seam (realistic comms)
    "PrivacyProvider",
    "PrivacyObserverProvider",
]
