"""``run_deployment`` — the entry point (spec → run → summary).

The thin, one-way wrapper: load a
:class:`~quam.deploy.spec.DeploymentSpec` (YAML path, dict, or object),
validate it, compile it to a ``ScenarioConfig``, and hand that to the EXISTING
``build_providers`` / ``Orchestrator`` / ``MetricCollector`` machinery — the
same shape as ``quam.scenarios.runner.run_scenario`` but sourced from a
deployment spec instead of loose overrides. The legacy ``run_scenario`` path is
untouched.
"""
from __future__ import annotations

from typing import Any, Dict, Union

from .spec import DeploymentSpec
from .validate import validate_or_raise


def _coerce_spec(spec: Union[str, Dict[str, Any], DeploymentSpec]) -> DeploymentSpec:
    if isinstance(spec, DeploymentSpec):
        return spec
    if isinstance(spec, str):
        return DeploymentSpec.from_yaml(spec)
    if isinstance(spec, dict):
        return DeploymentSpec.from_dict(spec)
    raise TypeError(f"run_deployment: spec must be a path, dict, or DeploymentSpec, got {type(spec)!r}")


def run_deployment(spec: Union[str, Dict[str, Any], DeploymentSpec], *, validate: bool = True) -> Dict[str, Any]:
    """Run one deployment spec end-to-end; return an aggregate metrics summary.

    ``spec`` may be a YAML file path, a plain dict, or a
    :class:`~quam.deploy.spec.DeploymentSpec`. Set ``validate=False`` to skip the
    validator (not recommended). The returned summary is the same shape
    ``run_scenario`` returns (``eens_kwh``, ``served_kwh``, ``mean_freq_hz``,
    ``backend``, ``defense_kpis``, …), plus ``name``.
    """
    # Imported here (not at module top) so ``import quam.deploy`` stays cheap and
    # free of the heavier scenario/provider graph until a deployment is actually run.
    from ..core.orchestrator import Orchestrator
    from ..scenarios.runner import MetricCollector, build_providers

    dep = _coerce_spec(spec)
    if validate:
        validate_or_raise(dep)

    cfg = dep.to_scenario_config()
    power_backend = str((cfg.params or {}).get("power_backend", "analytic"))
    quantum_backend = str((cfg.params or {}).get("quantum_backend", "analytic"))
    # Task 1 (T1a): forward the classical comms-model selection too, so a
    # deployment spec can opt into the ns-3-style persistent packet-queue backend
    # (``comms_backend="ns3"``) exactly as ``run_scenario`` already does. Default
    # "layered" reproduces today's build_providers() call byte-for-byte (the
    # factory default is also "layered"), so absent the field behaviour is
    # unchanged.
    comms_backend = str((cfg.params or {}).get("comms_backend", "layered"))
    providers = build_providers(
        power_backend=power_backend, quantum_backend=quantum_backend, comms_backend=comms_backend
    )
    collector = MetricCollector(step_s=cfg.step_s)
    world = Orchestrator(cfg, providers, on_step=collector.on_step).run()

    summary = collector.summary()
    summary["name"] = cfg.name
    summary["defense_kpis"] = dict(world.extra.get("defense_kpis", {}) or {})
    summary["threat_stats"] = dict(world.extra.get("threat_stats", {}) or {})
    # Resolve the actual backends from the providers (same as run_scenario).
    power_provider = providers[-1]
    describe = getattr(power_provider, "describe", None)
    summary["backend"] = (describe() or {}).get("backend", "analytic") if callable(describe) else "analytic"
    quantum_provider = providers[0]
    describe_q = getattr(quantum_provider, "describe", None)
    summary["quantum_backend_actual"] = (
        (describe_q() or {}).get("backend", "analytic") if callable(describe_q) else "analytic"
    )
    return summary


__all__ = ["run_deployment"]
