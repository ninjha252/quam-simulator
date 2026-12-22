"""Power subpackage: the analytic power-system backend for QuAM v2.

Ported from QuAM v1's energy/generation/frequency model. Exposes
:class:`AnalyticPowerProvider`, a :class:`quam.core.PowerProvider` that runs a
per-microgrid energy balance (generation + grid import + BESS + shedding) plus
an aggregate swing/droop frequency model -- pure Python, no extra dependencies.
The real solver/pandapower adapter sits behind the same contract.
"""

from .provider import AnalyticPowerProvider
from .generation import GenerationMix, SolarProfile, WindProfile, SMRProfile
from .energy import EnergyBalance, EnergyParams, EnergyResult, GridMode
from .dynamics import FrequencyDynamics, FrequencyDynamicsConfig
from .closed_loop import IslandingConfig, IslandingController
from .control_primary import DroopController, DroopParams, is_grid_forming
from .control_secondary import DerCapacity, SecondaryController, SecondaryParams
from .control_gate import ControlGate, MODE_DROOP_FALLBACK, MODE_SECONDARY

__all__ = [
    "AnalyticPowerProvider",
    "GenerationMix",
    "SolarProfile",
    "WindProfile",
    "SMRProfile",
    "EnergyBalance",
    "EnergyParams",
    "EnergyResult",
    "GridMode",
    "FrequencyDynamics",
    "FrequencyDynamicsConfig",
    "IslandingConfig",
    "IslandingController",
    # control hierarchy
    "DroopController",
    "DroopParams",
    "is_grid_forming",
    "DerCapacity",
    "SecondaryController",
    "SecondaryParams",
    "ControlGate",
    "MODE_SECONDARY",
    "MODE_DROOP_FALLBACK",
]
