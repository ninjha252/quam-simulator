"""QuAM v2 deployment layer — the custom-site "backbone".

Lets a user describe a *specific* microgrid installation (its real DER
portfolio, custom feeder, and control/comms architecture) as a
:class:`~quam.deploy.spec.DeploymentSpec` (dict or YAML) and run the SAME
cyber + energy experiments the built-in scenarios run — before any hardware is
installed.

The deployment layer is
strictly **additive / opt-in**: it compiles a spec down to an ordinary
:class:`~quam.core.config.ScenarioConfig` carrying a ``params["deployment"]``
block, so absent that block every provider takes exactly today's code path and
the existing regression stays byte-identical (non-negotiable).
"""
from __future__ import annotations

from .spec import (
    BusSpec,
    CommsSpec,
    DeploymentSpec,
    DERUnitSpec,
    FeederSpec,
    LineSpec,
    LoadSpec,
    MicrogridSpec,
    DER_KINDS,
    DER_ROLES,
)
from .validate import DeploymentValidationError, validate_deployment, validate_or_raise
from .run import run_deployment

__all__ = [
    "BusSpec",
    "CommsSpec",
    "DeploymentSpec",
    "DERUnitSpec",
    "FeederSpec",
    "LineSpec",
    "LoadSpec",
    "MicrogridSpec",
    "DER_KINDS",
    "DER_ROLES",
    "DeploymentValidationError",
    "validate_deployment",
    "validate_or_raise",
    "run_deployment",
]
