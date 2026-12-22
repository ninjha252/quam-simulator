"""Physical channel-noise model for the SeQUeNCe quantum substrate.

Layering (so analytic code can import the math without SeQUeNCe):

  * :mod:`kraus`         -- pure-numpy Kraus mechanisms + trajectory sampler.
  * :mod:`noise_model`   -- :class:`NoiseModel` (pure numpy; distance composition).
  * :mod:`noisy_channel` -- :class:`NoisyQuantumChannel` (imports SeQUeNCe; the
    worker venv only). Reached lazily via ``noise.NoisyQuantumChannel`` so that
    importing this package never pulls SeQUeNCe into an interpreter that lacks it.
  * :mod:`eavesdropper` -- :class:`InterceptResendEve` (imports SeQUeNCe; worker
    venv only; M3). Reached lazily for the same reason.

"""
from __future__ import annotations

from .kraus import (
    MECHANISM_ORDER,
    MECHANISMS,
    apply_density,
    build_kraus,
    check_completeness,
    compose_kraus,
    sample_trajectory,
)
from .noise_model import NoiseModel, compose_over_km

__all__ = [
    "MECHANISM_ORDER",
    "MECHANISMS",
    "apply_density",
    "build_kraus",
    "check_completeness",
    "compose_kraus",
    "sample_trajectory",
    "NoiseModel",
    "compose_over_km",
    "NoisyQuantumChannel",   # lazily resolved (SeQUeNCe-dependent)
    "InterceptResendEve",    # lazily resolved (SeQUeNCe-dependent, M3)
    "six_state_bases",       # lazily resolved (SeQUeNCe-dependent, M3)
]


def __getattr__(name: str):
    # PEP 562 lazy attribute: only import the SeQUeNCe-dependent pieces when they
    # are actually requested, so ``import quam.quantum.noise`` stays SeQUeNCe-free.
    if name == "NoisyQuantumChannel":
        from .noisy_channel import NoisyQuantumChannel
        return NoisyQuantumChannel
    if name in ("InterceptResendEve", "six_state_bases"):
        from . import eavesdropper as _e
        return getattr(_e, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
