"""Quantum-link domain — analytic backend (fast fallback) for QuAM v2.

The package ships the ANALYTIC QBER / secret-key model ported from v1. The
physically-simulated SeQUeNCe substrate will arrive behind the same
:class:`~quam.core.interfaces.QuantumLinkProvider` interface, so
:class:`AnalyticQuantumLinkProvider` is the clean swap seam.
"""
from .provider import AnalyticQuantumLinkProvider

__all__ = ["AnalyticQuantumLinkProvider"]
