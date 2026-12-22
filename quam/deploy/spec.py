"""The ``DeploymentSpec`` schema — a validated, YAML-loadable description of a
specific microgrid installation.

Mirrors :class:`quam.core.config.ScenarioConfig`'s loader discipline exactly
(``@dataclass`` + ``from_dict`` / ``from_yaml`` / ``to_dict``, lazy ``import
yaml``). A ``DeploymentSpec`` **compiles down to a ``ScenarioConfig``** (via
`to_scenario_config`) carrying a structured ``params["deployment"]`` block that
the (additively-taught, Phase 2+) power providers read to build per-microgrid
heterogeneous DER portfolios; absent that block, providers take exactly today's
global-scalar path — so the existing 46-check regression stays byte-identical
by *avoidance* (non-negotiable).

**Phase-1 scope note:** this module is the SPEC + LOADER + COMPILE. No provider
reads ``params["deployment"]`` yet (that is Phase 2), so compiling + running a
spec today executes on the existing default physics — the block is inert
scaffolding until Phase 2 wires the portfolio path. The validator lives in
:mod:`quam.deploy.validate`.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, List, Optional, Tuple


# Canonical vocabularies (the validator enforces these; kept here as the single
# source of truth so spec.py + validate.py + Phase-2 portfolio.py agree).
DER_KINDS = (
    "solar", "wind", "smr", "fuel_cell", "diesel", "gas", "battery", "ev_charging",
)
DER_ROLES = ("generator", "storage", "load")

# kind -> the ONLY role that kind may take (validator enforces).
DER_KIND_ROLE = {
    "solar": "generator", "wind": "generator", "smr": "generator",
    "fuel_cell": "generator", "diesel": "generator", "gas": "generator",
    "battery": "storage", "ev_charging": "load",
}


def _known_keys(cls) -> set:
    return {f.name for f in fields(cls)}


def _filter_known(cls, d: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only keys that are real fields of ``cls`` (unknown keys ignored,
    mirroring ``ScenarioConfig.from_dict``'s tolerant fold)."""
    known = _known_keys(cls)
    return {k: v for k, v in (d or {}).items() if k in known}


# ---------------------------------------------------------------------------
# Feeder sub-specs (consumed by Phase-3 build_custom_feeder; defined now)
# ---------------------------------------------------------------------------

@dataclass
class BusSpec:
    """One bus on a custom feeder."""
    name: str
    vn_kv: float = 20.0

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "BusSpec":
        return cls(**_filter_known(cls, d))


@dataclass
class LineSpec:
    """One line between two buses on a custom feeder (R-L-C parameters)."""
    name: str
    from_bus: str
    to_bus: str
    length_km: float = 0.5
    r: float = 0.4         # r_ohm_per_km
    x: float = 0.3         # x_ohm_per_km
    c_nf: float = 0.0      # c_nf_per_km
    max_i_ka: float = 1.0

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "LineSpec":
        return cls(**_filter_known(cls, d))


# ---------------------------------------------------------------------------
# DER unit + load + microgrid + feeder + comms
# ---------------------------------------------------------------------------

@dataclass
class DERUnitSpec:
    """One DER unit in a microgrid's (heterogeneous) portfolio.

    ``kind`` in :data:`DER_KINDS`; ``role`` in :data:`DER_ROLES`. For a battery,
    ``capacity_kw`` is the max (dis)charge power; ``params`` carries
    ``capacity_kwh``/``init_kwh``. EV charging is a LOAD (``role="load"``, a
    negative injection). ``params`` holds the
    type-specific physics inputs (ramp/fuel/SOC/etc., §1); Phase-2 profile
    classes consume them.
    """
    kind: str
    role: str = "generator"
    capacity_kw: float = 0.0
    bus: Optional[str] = None
    params: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DERUnitSpec":
        d = dict(d or {})
        return cls(
            kind=str(d.get("kind", "")),
            role=str(d.get("role", DER_KIND_ROLE.get(str(d.get("kind", "")), "generator"))),
            capacity_kw=float(d.get("capacity_kw", 0.0)),
            bus=(str(d["bus"]) if d.get("bus") is not None else None),
            params=dict(d.get("params", {}) or {}),
        )


@dataclass
class LoadSpec:
    """Load definitions for a microgrid (base / critical / flexible + import).

    Maps onto the existing ``EnergyParams`` fields: base ->
    ``base_load_kw``, critical -> ``critical_load_kw``, flexible ->
    ``ai_load_kw`` (the deferrable/pulse load), window -> ``ai_pulse_start_s``/
    ``ai_pulse_end_s``, import -> ``import_cap_kw``.
    """
    base_load_kw: float = 120.0
    critical_load_kw: float = 110.0
    flexible_load_kw: float = 60.0
    flexible_window_s: Tuple[float, float] = (200.0, 400.0)
    import_cap_kw: float = 60.0

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "LoadSpec":
        d = dict(d or {})
        win = d.get("flexible_window_s", (200.0, 400.0))
        if isinstance(win, (list, tuple)) and len(win) == 2:
            win = (float(win[0]), float(win[1]))
        else:
            win = (200.0, 400.0)
        return cls(
            base_load_kw=float(d.get("base_load_kw", 120.0)),
            critical_load_kw=float(d.get("critical_load_kw", 110.0)),
            flexible_load_kw=float(d.get("flexible_load_kw", 60.0)),
            flexible_window_s=win,
            import_cap_kw=float(d.get("import_cap_kw", 60.0)),
        )


@dataclass
class MicrogridSpec:
    """One microgrid: a heterogeneous DER portfolio + loads + a default host bus.

    ``name`` must follow the ``mg{i}`` convention (``mg0``, ``mg1``, …) — the
    whole codebase keys power/threat/defense state by ``mg{i}`` — and the
    validator requires the set of names to be exactly ``mg0..mg{N-1}``.
    """
    name: str
    ders: List[DERUnitSpec] = field(default_factory=list)
    load: LoadSpec = field(default_factory=LoadSpec)
    bus: Optional[str] = None

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "MicrogridSpec":
        d = dict(d or {})
        return cls(
            name=str(d.get("name", "")),
            ders=[DERUnitSpec.from_dict(x) for x in (d.get("ders", []) or [])],
            load=LoadSpec.from_dict(d.get("load", {}) or {}),
            bus=(str(d["bus"]) if d.get("bus") is not None else None),
        )


@dataclass
class FeederSpec:
    """The electrical feeder: a catalog name OR an inline custom feeder OR an
    import reference. Exactly one of the three should be
    given (validator enforces). Consumed by Phase-3 ``build_custom_feeder``.
    """
    catalog: Optional[str] = None          # existing curated catalog / size-tier alias
    buses: List[BusSpec] = field(default_factory=list)
    lines: List[LineSpec] = field(default_factory=list)
    pcc: Optional[str] = None
    import_ref: Optional[Dict[str, str]] = None   # {format: json|excel|mpc|ppc, path: ...}
    sn_mva: float = 1.0
    injection_scale: Optional[float] = None

    @property
    def mode(self) -> str:
        """Which feeder source this spec selects: ``catalog`` | ``custom`` | ``import`` | ``none``."""
        if self.import_ref:
            return "import"
        if self.buses or self.lines:
            return "custom"
        if self.catalog:
            return "catalog"
        return "none"

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "FeederSpec":
        d = dict(d or {})
        return cls(
            catalog=(str(d["catalog"]) if d.get("catalog") is not None else None),
            buses=[BusSpec.from_dict(x) for x in (d.get("buses", []) or [])],
            lines=[LineSpec.from_dict(x) for x in (d.get("lines", []) or [])],
            pcc=(str(d["pcc"]) if d.get("pcc") is not None else None),
            import_ref=(dict(d["import_ref"]) if d.get("import_ref") else None),
            sn_mva=float(d.get("sn_mva", 1.0)),
            injection_scale=(float(d["injection_scale"]) if d.get("injection_scale") is not None else None),
        )


@dataclass
class CommsSpec:
    """Control / comms / quantum-link architecture. ``size_tier`` drives the
    per-microgrid comms device counts (the ``feeder`` overload — this is
    the comms-sizing anchor, NOT the electrical feeder). ``qkd_links`` names the
    inter-MGCC edges that are QKD-capable (forward-looking; empty => classical).
    """
    coordination: str = "consensus"        # centralized | decentralized | consensus
    size_tier: str = "ieee13"              # feeder_sizing anchor (builder.py)
    qkd_links: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "CommsSpec":
        d = dict(d or {})
        return cls(
            coordination=str(d.get("coordination", "consensus")),
            size_tier=str(d.get("size_tier", "ieee13")),
            qkd_links=[str(x) for x in (d.get("qkd_links", []) or [])],
        )


@dataclass
class DeploymentSpec:
    """Top-level custom-site spec. Compiles to a ``ScenarioConfig``."""
    name: str = "deployment"
    seed: int = 0
    horizon_s: float = 3600.0
    step_s: float = 1.0
    microgrids: List[MicrogridSpec] = field(default_factory=list)
    feeder: FeederSpec = field(default_factory=FeederSpec)
    comms: CommsSpec = field(default_factory=CommsSpec)
    threat: Dict[str, Any] = field(default_factory=dict)    # REUSE existing param names verbatim
    defense: Dict[str, Any] = field(default_factory=dict)   # REUSE existing param names verbatim
    power_backend: str = "solver"          # "solver" (custom feeder) | "analytic"
    quantum_backend: str = "analytic"      # "analytic" | "sequence"
    comms_backend: str = "layered"         # "layered" (stateless per-tick rho) | "ns3" (persistent drop-tail packet queue)

    # -- loaders (mirror ScenarioConfig.from_dict / from_yaml) --------------
    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeploymentSpec":
        d = dict(d or {})
        return cls(
            name=str(d.get("name", "deployment")),
            seed=int(d.get("seed", 0)),
            horizon_s=float(d.get("horizon_s", 3600.0)),
            step_s=float(d.get("step_s", 1.0)),
            microgrids=[MicrogridSpec.from_dict(x) for x in (d.get("microgrids", []) or [])],
            feeder=FeederSpec.from_dict(d.get("feeder", {}) or {}),
            comms=CommsSpec.from_dict(d.get("comms", {}) or {}),
            threat=dict(d.get("threat", {}) or {}),
            defense=dict(d.get("defense", {}) or {}),
            power_backend=str(d.get("power_backend", "solver")),
            quantum_backend=str(d.get("quantum_backend", "analytic")),
            comms_backend=str(d.get("comms_backend", "layered")),
        )

    @classmethod
    def from_yaml(cls, path: str) -> "DeploymentSpec":
        import yaml  # optional dependency; only needed for YAML specs

        with open(path, "r") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})

    def to_dict(self) -> Dict[str, Any]:
        """Round-trippable plain-dict form (``asdict`` recurses the dataclasses;
        the ``flexible_window_s`` tuple becomes a list, which ``from_dict``
        coerces back)."""
        return asdict(self)

    # -- the compile step ---------------------------------------------------
    def to_scenario_config(self):
        """Compile to a :class:`quam.core.config.ScenarioConfig`.

        The threat/defense blocks are spread verbatim into ``params`` (so every
        existing provider fires exactly as today); ``power_backend`` /
        ``quantum_backend`` / ``comms_backend`` go into ``params`` (how backends
        are already selected in ``run_scenario``); and a structured ``params["deployment"]``
        block carries the per-microgrid portfolios + the custom ``FeederSpec``
        for the Phase-2+ providers to read. ``ScenarioConfig.feeder`` gets the
        COMMS size tier (the comms-sizing anchor); the ELECTRICAL feeder rides
        in ``params["deployment"]["feeder"]``.
        """
        from ..core.config import ScenarioConfig

        params: Dict[str, Any] = {}
        # Threat/defense reuse the existing scenario-param vocabulary verbatim.
        params.update(dict(self.threat or {}))
        params.update(dict(self.defense or {}))
        params["power_backend"] = self.power_backend
        params["quantum_backend"] = self.quantum_backend
        # ``comms_backend`` selects the classical comms model (Task 1, T1a):
        # "layered" (default, stateless per-tick rho) or "ns3" (persistent
        # drop-tail packet queue). Default "layered" is behaviourally inert --
        # ``run_scenario``/``run_deployment`` and every consumer resolve it via
        # ``params.get("comms_backend", "layered")``, so an explicit "layered"
        # is byte-identical to the key being absent.
        params["comms_backend"] = self.comms_backend
        # The structured deployment block (Phase-2+ providers read this; absent
        # => today's global-scalar path, byte-identical).
        params["deployment"] = {
            "microgrids": [mg.to_dict() if hasattr(mg, "to_dict") else asdict(mg) for mg in self.microgrids],
            "feeder": asdict(self.feeder),
            "qkd_links": list(self.comms.qkd_links),
        }
        return ScenarioConfig(
            name=self.name,
            seed=self.seed,
            horizon_s=self.horizon_s,
            step_s=self.step_s,
            feeder=self.comms.size_tier,           # comms device-sizing anchor
            n_microgrids=len(self.microgrids),
            coordination=self.comms.coordination,
            params=params,
        )


__all__ = [
    "BusSpec", "LineSpec", "DERUnitSpec", "LoadSpec", "MicrogridSpec",
    "FeederSpec", "CommsSpec", "DeploymentSpec",
    "DER_KINDS", "DER_ROLES", "DER_KIND_ROLE",
]
