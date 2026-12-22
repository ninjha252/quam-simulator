"""Self-test for E3: ``run_deployment`` forwards the ``comms_backend`` selection.

Before E3, :func:`quam.deploy.run.run_deployment` forwarded ``power_backend`` and
``quantum_backend`` from the compiled ``ScenarioConfig`` params into
``build_providers`` but silently dropped ``comms_backend`` -- so a
:class:`~quam.deploy.spec.DeploymentSpec` could never select the ns-3-style
persistent packet-queue comms model (``comms_backend="ns3"``) even though
``run_scenario`` / ``build_providers`` already support it. E3 adds a
``comms_backend`` field to the spec (default ``"layered"``), compiles it into
``params["comms_backend"]``, and threads it through ``run_deployment``.

This proves, without touching ``regression.py`` (a sibling agent owns it):

  1. NS3 SELECTION: a deployment with ``comms_backend="ns3"`` compiles to
     ``params["comms_backend"] == "ns3"``, ``run_deployment`` passes that exact
     value into ``build_providers``, and the comms provider actually built is the
     persistent-queue :class:`~quam.comms.ns3_provider.Ns3CommsProvider`
     (``describe()["backend"] == "ns3"``) -- NOT the stateless analytic
     :class:`~quam.comms.delivery.LayeredCommsProvider`.

  2. DEFAULT IS LAYERED: absent the field, the compiled param resolves to
     ``"layered"``, ``run_deployment`` passes ``"layered"`` into
     ``build_providers``, and the comms provider built is EXACTLY
     ``LayeredCommsProvider`` (not the ns-3 subclass).

  3. BYTE-IDENTITY (absent the field): a default deployment run through the NEW
     ``run_deployment`` yields a summary bit-for-bit identical to the PRE-E3 code
     path (build providers with no ``comms_backend`` kwarg, on a params dict with
     no ``comms_backend`` key). This demonstrates the additive change is inert on
     the default path -- the extra param key and the extra kwarg (both equal to
     the "layered" default) change nothing.

Runs entirely on the analytic power + quantum backends (no pandapower, no
SeQUeNCe worker subprocess), so it is fast and dependency-free.

Run:  python3 -m quam.deploy._selftest_comms_backend
"""
from __future__ import annotations

import math
from typing import Any, Dict, Optional


def _deep_equal(a: Any, b: Any) -> bool:
    """Byte-identity comparison that treats two NaNs as identical.

    The summaries carry defense-KPI rates that are legitimately NaN (0/0 when no
    action messages flow); IEEE-754 makes ``nan != nan``, so a plain ``==`` on the
    summary dicts would spuriously report a difference where both paths produced
    the SAME NaN. Everything else compares by value/structure exactly."""
    if isinstance(a, float) and isinstance(b, float):
        return a == b or (math.isnan(a) and math.isnan(b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_deep_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_deep_equal(x, y) for x, y in zip(a, b))
    return a == b


def _spec(comms_backend: Optional[str] = None) -> Dict[str, Any]:
    """A minimal, valid analytic 2-microgrid deployment spec dict.

    ``comms_backend`` omitted entirely when ``None`` (so we exercise the
    absent-field default path), else set explicitly.
    """
    d: Dict[str, Any] = {
        "name": "e3_comms_backend", "seed": 7, "horizon_s": 20.0, "step_s": 1.0,
        "power_backend": "analytic", "quantum_backend": "analytic",
        "feeder": {"catalog": "ieee13"},
        "comms": {"coordination": "centralized", "size_tier": "ieee13"},
        "microgrids": [
            {"name": "mg0",
             "ders": [{"kind": "solar", "capacity_kw": 60},
                      {"kind": "smr", "capacity_kw": 50, "params": {"availability": 0.90}}]},
            {"name": "mg1",
             "ders": [{"kind": "solar", "capacity_kw": 60},
                      {"kind": "smr", "capacity_kw": 50, "params": {"availability": 0.90}}]},
        ],
    }
    if comms_backend is not None:
        d["comms_backend"] = comms_backend
    return d


def _comms_provider(providers):
    """The provider in the built chain that owns delivery (``name == "comms"``)."""
    for p in providers:
        if getattr(p, "name", None) == "comms":
            return p
    raise AssertionError("no provider named 'comms' in the built chain")


def _run_deployment_capturing(spec_dict):
    """Run ``run_deployment`` while spying on ``build_providers`` so we can see the
    exact ``comms_backend`` kwarg it forwarded AND the actual providers built.

    ``run_deployment`` does ``from ..scenarios.runner import build_providers``
    INSIDE its body, so it re-reads the module attribute each call -- patching the
    module attribute before the call is picked up (the standard project spy seam).
    """
    import quam.scenarios.runner as _runner
    from quam.deploy import run_deployment

    real = _runner.build_providers
    captured: Dict[str, Any] = {}

    def _spy(*args, **kwargs):
        captured["kwargs"] = dict(kwargs)
        provs = real(*args, **kwargs)
        captured["providers"] = provs
        return provs

    _runner.build_providers = _spy
    try:
        summary = run_deployment(spec_dict)
    finally:
        _runner.build_providers = real
    return summary, captured


def _check_ns3_selection() -> None:
    from quam.deploy.spec import DeploymentSpec
    from quam.comms.ns3_provider import Ns3CommsProvider

    # Compile: the spec's comms_backend reaches params verbatim.
    cfg = DeploymentSpec.from_dict(_spec("ns3")).to_scenario_config()
    assert cfg.params.get("comms_backend") == "ns3", (
        f"to_scenario_config did not carry comms_backend into params: {cfg.params.get('comms_backend')!r}"
    )

    # run_deployment forwards it, and the persistent-queue provider is what gets built.
    summary, captured = _run_deployment_capturing(_spec("ns3"))
    assert captured["kwargs"].get("comms_backend") == "ns3", (
        f"run_deployment did not forward comms_backend='ns3' to build_providers: "
        f"got {captured['kwargs'].get('comms_backend')!r}"
    )
    comms = _comms_provider(captured["providers"])
    assert isinstance(comms, Ns3CommsProvider), (
        f"ns3 deployment built {type(comms).__name__}, not the persistent-queue Ns3CommsProvider"
    )
    backend = (comms.describe() or {}).get("backend")
    assert backend == "ns3", f"built comms provider describe()['backend'] != 'ns3': {backend!r}"
    assert summary["name"] == "e3_comms_backend", "deployment did not actually run to a summary"
    print("[1] ns3 selection: comms_backend='ns3' -> params['comms_backend']=='ns3', run_deployment forwards "
          "it, and Ns3CommsProvider (persistent drop-tail queue, describe()['backend']=='ns3') is built OK")


def _check_default_is_layered() -> None:
    from quam.comms.delivery import LayeredCommsProvider
    from quam.comms.ns3_provider import Ns3CommsProvider

    summary, captured = _run_deployment_capturing(_spec(None))
    assert captured["kwargs"].get("comms_backend") == "layered", (
        f"absent the field, run_deployment should forward comms_backend='layered', "
        f"got {captured['kwargs'].get('comms_backend')!r}"
    )
    comms = _comms_provider(captured["providers"])
    # Ns3CommsProvider subclasses LayeredCommsProvider, so require the EXACT base type.
    assert type(comms) is LayeredCommsProvider, (
        f"default deployment built {type(comms).__name__}, expected the stateless LayeredCommsProvider"
    )
    assert not isinstance(comms, Ns3CommsProvider), "default deployment must NOT build the ns-3 queue provider"
    assert summary["name"] == "e3_comms_backend"
    print("[2] default is layered: no comms_backend field -> build_providers gets 'layered' and the exact "
          "LayeredCommsProvider (stateless per-tick rho) is built (never the ns-3 subclass) OK")


def _run_pre_e3(spec_dict):
    """Reproduce the PRE-E3 ``run_deployment`` EXACTLY: build providers with no
    ``comms_backend`` kwarg, on a params dict with the ``comms_backend`` key
    removed. The summary-assembly below mirrors ``quam.deploy.run.run_deployment``
    line-for-line (minus the E3 forwarding), so an equal summary proves the E3
    change is inert on the default path."""
    from quam.deploy.spec import DeploymentSpec
    from quam.deploy.validate import validate_or_raise
    from quam.core.orchestrator import Orchestrator
    from quam.scenarios.runner import MetricCollector, build_providers

    dep = DeploymentSpec.from_dict(spec_dict)
    validate_or_raise(dep)
    cfg = dep.to_scenario_config()
    # Simulate the pre-E3 to_scenario_config (which did not emit this key).
    if cfg.params is not None:
        cfg.params.pop("comms_backend", None)
    power_backend = str((cfg.params or {}).get("power_backend", "analytic"))
    quantum_backend = str((cfg.params or {}).get("quantum_backend", "analytic"))
    # Pre-E3 call site: NO comms_backend kwarg.
    providers = build_providers(power_backend=power_backend, quantum_backend=quantum_backend)
    collector = MetricCollector(step_s=cfg.step_s)
    world = Orchestrator(cfg, providers, on_step=collector.on_step).run()

    summary = collector.summary()
    summary["name"] = cfg.name
    summary["defense_kpis"] = dict(world.extra.get("defense_kpis", {}) or {})
    summary["threat_stats"] = dict(world.extra.get("threat_stats", {}) or {})
    power_provider = providers[-1]
    describe = getattr(power_provider, "describe", None)
    summary["backend"] = (describe() or {}).get("backend", "analytic") if callable(describe) else "analytic"
    quantum_provider = providers[0]
    describe_q = getattr(quantum_provider, "describe", None)
    summary["quantum_backend_actual"] = (
        (describe_q() or {}).get("backend", "analytic") if callable(describe_q) else "analytic"
    )
    return summary


def _check_byte_identity() -> None:
    from quam.deploy import run_deployment

    new = run_deployment(_spec(None))   # E3 code path (params gains comms_backend='layered')
    old = _run_pre_e3(_spec(None))      # faithful pre-E3 reproduction (no comms_backend anywhere)

    assert set(new.keys()) == set(old.keys()), (
        f"summary key sets diverged: new-only={set(new) - set(old)}, old-only={set(old) - set(new)}"
    )
    for k in new:
        assert _deep_equal(new[k], old[k]), (
            f"byte-identity broken on summary['{k}']: new={new[k]!r} old={old[k]!r}"
        )
    print(f"[3] byte-identity: a default deployment through the NEW run_deployment is bit-for-bit identical to "
          f"the pre-E3 path across all {len(new)} summary keys "
          f"(served={new['served_kwh']:.4f} kWh, eens={new['eens_kwh']:.4f} kWh) OK")


def main() -> int:
    _check_ns3_selection()
    _check_default_is_layered()
    _check_byte_identity()
    print("DEPLOY COMMS_BACKEND SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
