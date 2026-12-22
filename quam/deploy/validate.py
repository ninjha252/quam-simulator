"""Validator for :class:`~quam.deploy.spec.DeploymentSpec` — clear, actionable
errors.

:func:`validate_deployment` returns a list of human-readable error strings
(empty => valid). :func:`validate_or_raise` raises
:class:`DeploymentValidationError` with all errors joined, so a user driving the
tool gets every problem at once, not one-at-a-time.

Design intent: catch the mistakes a real user writing a site spec will actually
make — an unknown DER ``kind``, a non-positive capacity, an EV unit mislabeled
as a generator, a battery missing its ``capacity_kwh``, a DER placed on
a bus that does not exist, an inline custom feeder with no PCC or dangling line
endpoints, microgrid names that break the ``mg{i}`` convention the rest of the
codebase depends on.
"""
from __future__ import annotations

from typing import List

from .spec import (
    DER_KINDS,
    DER_KIND_ROLE,
    DER_ROLES,
    DeploymentSpec,
    FeederSpec,
    MicrogridSpec,
)


class DeploymentValidationError(ValueError):
    """Raised by :func:`validate_or_raise` when a spec is invalid."""


def _validate_der(mg_name: str, idx: int, der, feeder_bus_names: set, errors: List[str]) -> None:
    where = f"microgrid {mg_name!r} DER #{idx} (kind={der.kind!r})"
    if der.kind not in DER_KINDS:
        errors.append(f"{where}: unknown DER kind {der.kind!r}; allowed: {sorted(DER_KINDS)}")
        return  # further checks assume a known kind
    if der.role not in DER_ROLES:
        errors.append(f"{where}: unknown role {der.role!r}; allowed: {sorted(DER_ROLES)}")
    else:
        expected_role = DER_KIND_ROLE.get(der.kind)
        if expected_role is not None and der.role != expected_role:
            errors.append(
                f"{where}: kind {der.kind!r} must have role {expected_role!r}, got {der.role!r} "
                f"(e.g. ev_charging is a load, battery is storage, generators are 'generator')"
            )
    # EV capacity may be given directly OR derived from n_ports * port_kw.
    effective_cap = der.capacity_kw
    if der.kind == "ev_charging" and effective_cap <= 0:
        effective_cap = float(der.params.get("n_ports", 0.0)) * float(der.params.get("port_kw", 0.0))
    if effective_cap <= 0:
        hint = " (set capacity_kw, or n_ports and port_kw)" if der.kind == "ev_charging" else ""
        errors.append(f"{where}: capacity_kw must be > 0, got {der.capacity_kw}{hint}")
    if der.kind == "battery":
        cap_kwh = der.params.get("capacity_kwh")
        if cap_kwh is None or float(cap_kwh) <= 0:
            errors.append(f"{where}: battery requires params.capacity_kwh > 0")
    if der.kind == "ev_charging" and der.role != "load":
        # already flagged above, but state the specific product rule loudly
        errors.append(f"{where}: ev_charging must be role='load' (negative injection); V2G is out of scope")
    if der.bus is not None and feeder_bus_names and der.bus not in feeder_bus_names:
        errors.append(
            f"{where}: bus {der.bus!r} is not a bus on the custom feeder "
            f"(known buses: {sorted(feeder_bus_names)})"
        )


def _validate_feeder(feeder: FeederSpec, errors: List[str]) -> set:
    """Validate the feeder spec; returns the set of known custom-bus names (empty
    for catalog/import feeders, so per-DER bus checks are skipped for those)."""
    mode = feeder.mode
    # Count how many sources are set; exactly one is expected.
    sources = sum([bool(feeder.catalog), bool(feeder.buses or feeder.lines), bool(feeder.import_ref)])
    if sources == 0:
        errors.append(
            "feeder: no feeder source given — set one of `catalog`, an inline custom feeder "
            "(`buses` + `lines` + `pcc`), or `import_ref`"
        )
        return set()
    if sources > 1:
        errors.append(
            "feeder: more than one feeder source set — choose exactly one of "
            "`catalog` / inline custom / `import_ref`"
        )
    bus_names = {b.name for b in feeder.buses}
    if mode == "custom":
        if len(bus_names) != len(feeder.buses):
            errors.append("feeder: duplicate custom bus names")
        if not feeder.pcc:
            errors.append("feeder: an inline custom feeder must set `pcc` (the slack / point of common coupling)")
        elif feeder.pcc not in bus_names:
            errors.append(f"feeder: pcc {feeder.pcc!r} is not one of the declared buses {sorted(bus_names)}")
        if not feeder.lines:
            errors.append("feeder: an inline custom feeder must declare at least one line")
        for ln in feeder.lines:
            for endpoint, label in ((ln.from_bus, "from_bus"), (ln.to_bus, "to_bus")):
                if endpoint not in bus_names:
                    errors.append(f"feeder line {ln.name!r}: {label} {endpoint!r} is not a declared bus")
            if ln.length_km <= 0:
                errors.append(f"feeder line {ln.name!r}: length_km must be > 0, got {ln.length_km}")
    if mode == "import":
        fmt = (feeder.import_ref or {}).get("format")
        path = (feeder.import_ref or {}).get("path")
        if fmt not in ("json", "excel", "mpc", "ppc"):
            errors.append(f"feeder.import_ref.format must be one of json|excel|mpc|ppc, got {fmt!r}")
        if not path:
            errors.append("feeder.import_ref.path is required")
    return bus_names if mode == "custom" else set()


def _validate_microgrid(mg: MicrogridSpec, feeder_bus_names: set, errors: List[str]) -> None:
    if not mg.ders:
        errors.append(f"microgrid {mg.name!r}: has no DER units (an empty portfolio cannot serve load)")
    if mg.bus is not None and feeder_bus_names and mg.bus not in feeder_bus_names:
        errors.append(
            f"microgrid {mg.name!r}: default bus {mg.bus!r} is not a bus on the custom feeder "
            f"(known: {sorted(feeder_bus_names)})"
        )
    for lc_name, lc_val in (
        ("base_load_kw", mg.load.base_load_kw),
        ("critical_load_kw", mg.load.critical_load_kw),
        ("flexible_load_kw", mg.load.flexible_load_kw),
        ("import_cap_kw", mg.load.import_cap_kw),
    ):
        if lc_val < 0:
            errors.append(f"microgrid {mg.name!r}: load.{lc_name} must be >= 0, got {lc_val}")
    for i, der in enumerate(mg.ders):
        _validate_der(mg.name, i, der, feeder_bus_names, errors)


def validate_deployment(spec: DeploymentSpec) -> List[str]:
    """Return a list of human-readable validation errors (empty => valid)."""
    errors: List[str] = []

    if not spec.microgrids:
        errors.append("deployment: has no microgrids")
    if spec.step_s <= 0:
        errors.append(f"deployment: step_s must be > 0, got {spec.step_s}")
    if spec.horizon_s <= 0:
        errors.append(f"deployment: horizon_s must be > 0, got {spec.horizon_s}")
    if spec.power_backend not in ("solver", "analytic"):
        errors.append(f"deployment: power_backend must be 'solver' or 'analytic', got {spec.power_backend!r}")
    if spec.quantum_backend not in ("analytic", "sequence"):
        errors.append(f"deployment: quantum_backend must be 'analytic' or 'sequence', got {spec.quantum_backend!r}")
    if spec.comms_backend not in ("layered", "ns3"):
        errors.append(f"deployment: comms_backend must be 'layered' or 'ns3', got {spec.comms_backend!r}")
    if spec.comms.coordination not in ("centralized", "decentralized", "consensus"):
        errors.append(
            f"deployment: comms.coordination must be centralized|decentralized|consensus, "
            f"got {spec.comms.coordination!r}"
        )

    # Microgrid names must be exactly mg0..mg{N-1} (the codebase keys everything
    # by mg{i}; a mismatch would silently desync the portfolio from the providers).
    names = [mg.name for mg in spec.microgrids]
    expected = [f"mg{i}" for i in range(len(spec.microgrids))]
    if names != expected:
        if sorted(names) == sorted(expected):
            errors.append(f"deployment: microgrids must be ordered mg0..mg{len(names)-1}, got {names}")
        else:
            errors.append(
                f"deployment: microgrid names must be exactly {expected} (the mg{{i}} convention), got {names}"
            )

    feeder_bus_names = _validate_feeder(spec.feeder, errors)
    for mg in spec.microgrids:
        _validate_microgrid(mg, feeder_bus_names, errors)

    return errors


def validate_or_raise(spec: DeploymentSpec) -> None:
    """Validate ``spec``; raise :class:`DeploymentValidationError` (all errors
    joined) if invalid, else return ``None``."""
    errors = validate_deployment(spec)
    if errors:
        joined = "\n  - ".join(errors)
        raise DeploymentValidationError(
            f"deployment spec {spec.name!r} has {len(errors)} error(s):\n  - {joined}"
        )


__all__ = ["DeploymentValidationError", "validate_deployment", "validate_or_raise"]
