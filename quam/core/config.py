"""Scenario configuration (dict / YAML) with deterministic seeding."""
from __future__ import annotations

from dataclasses import dataclass, field, fields, asdict
from typing import Any, Dict


@dataclass
class ScenarioConfig:
    """One simulation scenario. Unknown keys are folded into ``params``."""

    name: str = "baseline"
    seed: int = 0
    horizon_s: float = 3600.0
    step_s: float = 1.0
    feeder: str = "ieee13"            # size-tier alias -> cigre_mv / case33bw / mv_oberrhein
                                      # (see quam/power/feeders.py); NOT literal IEEE feeders
    n_microgrids: int = 3
    coordination: str = "consensus"   # centralized | decentralized | consensus
    params: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ScenarioConfig":
        known = {f.name for f in fields(cls)} - {"params"}
        base = {k: v for k, v in d.items() if k in known}
        params = dict(d.get("params", {}))
        params.update({k: v for k, v in d.items() if k not in known and k != "params"})
        return cls(**base, params=params)

    @classmethod
    def from_yaml(cls, path: str) -> "ScenarioConfig":
        import yaml  # optional dependency; only needed for YAML scenarios

        with open(path, "r") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def n_steps(self) -> int:
        return int(round(self.horizon_s / self.step_s))
