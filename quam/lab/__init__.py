"""``quam.lab`` — single-layer micro-experiments.

The full co-simulation answers system questions. These answer *layer* questions,
in milliseconds and without the coupling: the key supply on its own, the swing
model on its own, the authentication primitive on its own, and a bare
orchestrator for a chain you assembled yourself.

Every one of these reuses the exact production classes, so a number measured here
is the number the full simulator would use.
"""
from __future__ import annotations

from quam.lab.chain import run_chain
from quam.lab.mac import MacChannel, forgery_trial
from quam.lab.qkd import (
    abort_qber, protocol_comparison, protocols, qber_scan, secret_fraction,
)
from quam.lab.transient import frequency_response

__all__ = [
    "run_chain",
    "secret_fraction", "abort_qber", "protocol_comparison", "qber_scan", "protocols",
    "frequency_response",
    "MacChannel", "forgery_trial",
]
