"""QuAM — a co-simulation testbed for quantum-augmented microgrid cybersecurity.

QuAM couples a live quantum-communication substrate (the SeQUeNCe simulator) with
packet-level network queueing and a transient-stability power model, so that the
system-level trade-off between quantum-augmented protection and its operational
overhead can be measured rather than assumed. On top of that substrate it
reproduces the operating mechanisms of documented cyber-physical attacks
(Industroyer, TRITON, Maroochy, coordinated protocol flooding), quantum-channel
attacks (photon-number-splitting, Trojan-horse), and a harvest-now-decrypt-later
adversary against post-quantum cryptography.

Quickstart
----------
::

    import quam

    result = (
        quam.Scenario(name="industroyer-vs-qds", horizon_s=600)
        .with_comms(backend="ns3")
        .with_attack("industroyer", mode="iec104", start_s=120)
        .with_defense("qds")
        .run()
    )
    print(result.eens_kwh, result.false_allow_rate)

``quam.list_attacks()`` / ``quam.list_defenses()`` enumerate what is available;
``quam.describe_attack(name)`` gives options, defaults and citations.

Extending
---------
Register your own components and they behave like built-ins::

    quam.register_attack(quam.ComponentSpec(
        name="my_attack", kind="attack", params_key="my_attack",
        summary="...", options=(quam.Option("rate", 1.0, "msgs/s"),)))
    quam.register_provider("my_attack", MyProvider, after="comms")

    quam.Scenario().with_attack("my_attack", rate=5.0).with_provider("my_attack").run()

A custom key-distribution protocol slots into the quantum layer the same way, via
:func:`register_qkd_protocol`.

Layers below the facade
-----------------------
``quam.core`` (orchestrator, provider contract, WorldState) · ``quam.power`` ·
``quam.comms`` · ``quam.quantum`` · ``quam.threats`` · ``quam.defenses`` ·
``quam.proto.quantum`` (the eight quantum-defense primitives) · ``quam.crypto``
(the PQC baseline) · ``quam.deploy`` (YAML deployment specs) · ``quam.analysis``
(multi-seed batches and sweeps) · ``quam.lab`` (single-layer micro-experiments).

The historical entry point ``quam.scenarios.runner.run_scenario`` is unchanged and
remains the exact contract this facade composes.
"""
from __future__ import annotations

from typing import Any

__version__ = "2.1.0"

#: Attribute name -> the module it is imported from. Resolved lazily by
#: ``__getattr__`` so that ``import quam`` stays cheap (importing the facade must
#: not drag in the whole provider graph, pandapower or Streamlit).
_LAZY = {
    # -- the public API --------------------------------------------------
    "Scenario": "quam.api",
    "Result": "quam.api",
    "Issue": "quam.api",
    "ValidationError": "quam.api",
    "run": "quam.api",
    "list_attacks": "quam.api",
    "list_defenses": "quam.api",
    "list_qkd_protocols": "quam.api",
    "describe_attack": "quam.api",
    "describe_defense": "quam.api",
    # -- extension points ------------------------------------------------
    "register_attack": "quam.registry",
    "register_defense": "quam.registry",
    "register_provider": "quam.registry",
    "register_qkd_protocol": "quam.registry",
    "load_plugins": "quam.registry",
    "ComponentSpec": "quam.catalog",
    "Option": "quam.catalog",
    "Requirement": "quam.catalog",
    # -- the raw contract, for people who want it ------------------------
    "run_scenario": "quam.scenarios.runner",
    "build_providers": "quam.scenarios.runner",
    "ScenarioConfig": "quam.core.config",
    "Orchestrator": "quam.core.orchestrator",
    "Provider": "quam.core.interfaces",
    "WorldState": "quam.core.interfaces",
    # -- analysis + deployment -------------------------------------------
    "run_batch": "quam.analysis",
    "sweep": "quam.analysis",
    "run_deployment": "quam.deploy.run",
}

__all__ = ["__version__", *sorted(_LAZY)]


def __getattr__(name: str) -> Any:
    """PEP 562 lazy attribute resolution (keeps ``import quam`` dependency-free)."""
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module 'quam' has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(module), name)
    globals()[name] = value  # cache, so this happens once per attribute
    return value


def __dir__():
    return sorted(__all__)
