"""DER-fleet compromise via a trusted aggregator (H3, 2026-09-23).

THREAT MODEL
------------
Many distributed energy resources (rooftop PV inverters, batteries, EV chargers) are
managed remotely: a vendor cloud or a utility DER aggregator pushes setpoints over a
standard management protocol (IEEE 2030.5 / SunSpec Modbus). Compromise that
aggregator and you can push a malicious setpoint to the whole fleet at once, through
a channel the inverters are CONFIGURED TO TRUST. This concern became concrete in
2024-2025 with reporting on undocumented remote-communication components in imported
solar inverters, and it is the generation-side counterpart of MadIoT (Soltan et al.,
USENIX Security 2018), which attacks demand.

WHY IT MATTERS FOR THE QUANTUM-vs-CLASSICAL COMPARISON
------------------------------------------------------
The malicious setpoints arrive AUTHENTICATED, from the legitimate aggregator. Message
authentication -- classical 62351-5, PQC, or QDS -- verifies the sender and therefore
ADMITS them. Like the insider, this is an authorization problem, not an authentication
one. What bounds it is local: an inverter that refuses remotely commanded changes
larger than a locally configured limit, whoever sends them. That is modelled here as
the ``der_local_limits`` defense.

WHAT THE PROVIDER DOES (opt-in, ``params["der_fleet"]``)
-------------------------------------------------------
During its window it curtails a fraction of the TARGET microgrid's inverter-based
capacity (solar + battery + wind, read from the deployment spec when one is present)
and writes the lost generation to ``world.extra[DER_FLEET_GEN_LOSS_KW]``. The power
provider subtracts it on the dynamics path, composing additively with Aurora
and Industroyer. Without a deployment spec it falls back to Aurora's homogeneous
nominal reference, so the attack still bites, just without per-target heterogeneity.

PROJECT-OWN VALUES (flagged)
----------------------------
``curtail_frac`` default 0.8 and the ``der_local_limits`` cap default 0.2 are scenario
inputs chosen for illustration, not cited figures.

Absent ``params["der_fleet"]`` nothing is written -> byte-identical.
"""

from __future__ import annotations

import random
from typing import Any, Dict, Optional

from quam.core import Provider, WorldState
from quam.core.loop_keys import DER_FLEET_GEN_LOSS_KW, DER_FLEET_STATS

_INVERTER_KINDS = ("solar", "pv", "battery", "wind", "storage")


def _target_inverter_kw(params: Dict[str, Any], target: str) -> Optional[float]:
    """Inverter-based capacity of ``target`` from a deployment spec, if present."""
    dep = params.get("deployment") or {}
    for mg in (dep.get("microgrids") or []):
        if str(mg.get("name")) == str(target):
            return float(sum(float(d.get("capacity_kw", 0.0) or 0.0)
                             for d in (mg.get("ders") or [])
                             if str(d.get("kind", "")).lower() in _INVERTER_KINDS))
    return None


class DerFleetThreatProvider(Provider):
    name = "der_fleet"

    def __init__(self) -> None:
        self.active = False
        self.loss_kw = 0.0
        self.stats: Dict[str, Any] = {}

    def setup(self, scenario, rng: random.Random) -> None:
        p: Dict[str, Any] = dict(getattr(scenario, "params", {}) or {})
        cfg_raw = p.get("der_fleet", None)
        self.active = bool(cfg_raw) and (not isinstance(cfg_raw, dict) or cfg_raw.get("enabled", True))
        self.stats = {}
        if not self.active:
            return
        cfg = cfg_raw if isinstance(cfg_raw, dict) else {}
        self.start_s = float(cfg.get("start_s", p.get("attack_start_s", 0.0)))
        self.end_s = float(cfg.get("end_s", p.get("attack_end_s", 1e18)))
        self.target = str(cfg.get("target_mg", "mg0"))
        curtail = float(cfg.get("curtail_frac", 0.8))
        inv = _target_inverter_kw(p, self.target)
        if inv is None:   # no deployment spec: Aurora's homogeneous nominal, per microgrid
            base = float(p.get("base_load_kw", 120.0))
            flex = float(p.get("ai_load_kw", p.get("flexible_load_kw", 60.0)))
            inv, source = max(1.0, base + flex), "nominal (no deployment spec)"
        else:
            source = "deployment spec"
        # Defense: local limits at the inverter cap ANY remotely commanded curtailment,
        # authenticated or not. The only control here that bounds a trusted channel.
        limit = p.get("der_local_limits")
        cap = float(limit.get("max_remote_curtail_frac", 0.2)) if isinstance(limit, dict) else (
            0.2 if limit else None)
        applied = min(curtail, cap) if cap is not None else curtail
        self.loss_kw = applied * inv
        self.stats = {"target_mg": self.target, "inverter_kw": round(inv, 3),
                      "inverter_source": source, "curtail_frac_commanded": curtail,
                      "curtail_frac_applied": applied, "local_limit": cap,
                      "gen_loss_kw": round(self.loss_kw, 3), "active_ticks": 0}

    def step(self, world: WorldState) -> None:
        if not self.active:
            return
        t = float(world.clock.t_s)
        if self.start_s <= t <= self.end_s and self.loss_kw > 0.0:
            world.extra[DER_FLEET_GEN_LOSS_KW] = self.loss_kw
            self.stats["active_ticks"] += 1
        else:
            world.extra.pop(DER_FLEET_GEN_LOSS_KW, None)
        world.extra[DER_FLEET_STATS] = dict(self.stats)
        world.extra.setdefault("threat_stats", {})["der_fleet"] = dict(self.stats)


__all__ = ["DerFleetThreatProvider"]
