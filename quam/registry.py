"""Extension registry — plug your own attacks, defenses, protocols and providers in.

QuAM ships a catalog of built-in components (:mod:`quam.catalog`). This module is
the seam that lets a *user* add to it without forking the codebase, which is the
difference between a research script and a tool other people can build on.

Four things are registrable:

``register_attack`` / ``register_defense``
    A :class:`~quam.catalog.ComponentSpec` describing a params fragment, so your
    component appears in ``quam list``, is validated like a built-in, and can be
    armed with ``Scenario.with_attack("your_name", ...)``.

``register_provider``
    A factory returning a :class:`~quam.core.interfaces.Provider`, plus the chain
    anchor it should run at. This is how a component gets *behaviour*: QuAM's
    orchestrator is an ordered provider chain, and placement relative to comms,
    the defense gate and the power solve is a modelling decision, so you state it.

``register_qkd_protocol``
    A :class:`~quam.quantum.qkd_protocols.ProtocolSpec` selectable via
    ``params["qkd_protocol"]`` alongside BB84, six-state, B92, E91, SARG04 and COW.

Registrations are process-local. A separate distribution can register on import by
advertising a ``quam.plugins`` entry point (see :func:`load_plugins`)::

    # in the plugin package's pyproject.toml
    [project.entry-points."quam.plugins"]
    my_lab = "my_lab.quam_ext:register"

Built-ins are never shadowed silently: registering over one raises unless you pass
``override=True``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Tuple

from quam import catalog as _catalog
from quam.catalog import ComponentSpec, Option, Requirement

__all__ = [
    "ProviderRegistration",
    "register_attack", "register_defense", "register_provider", "register_qkd_protocol",
    "get_attack", "get_defense", "get_provider",
    "attacks", "defenses", "providers", "qkd_protocols",
    "load_plugins", "reset",
    "ComponentSpec", "Option", "Requirement",
]


@dataclass(frozen=True)
class ProviderRegistration:
    """A user provider plus where it belongs in the co-simulation chain.

    Exactly one of ``after`` / ``before`` names a slot of the built-in chain (see
    ``quam.scenarios.runner.CHAIN_SLOTS``). Placement is semantic: a provider that
    forges telemetry must run before the power solve to have any effect, and one
    that judges delivered commands must run after comms.
    """

    name: str
    factory: Callable[[], Any]
    after: Optional[str] = None
    before: Optional[str] = None
    doc: str = ""

    def build(self) -> Any:
        provider = self.factory()
        if not hasattr(provider, "setup") or not hasattr(provider, "step"):
            raise TypeError(
                f"provider {self.name!r}: factory returned {type(provider).__name__}, which is "
                "not a Provider (needs setup(scenario, rng) and step(world))"
            )
        return provider


_ATTACKS: Dict[str, ComponentSpec] = {}
_DEFENSES: Dict[str, ComponentSpec] = {}
_PROVIDERS: Dict[str, ProviderRegistration] = {}
_PLUGINS_LOADED = False


def _register_component(
    store: Dict[str, ComponentSpec],
    builtins: Dict[str, ComponentSpec],
    spec: ComponentSpec,
    kind: str,
    override: bool,
) -> ComponentSpec:
    name = str(spec.name).strip().lower()
    if spec.kind != kind:
        raise ValueError(f"{name!r}: spec.kind is {spec.kind!r}, expected {kind!r}")
    if spec.builder is None and spec.params_key is None:
        raise ValueError(f"{name!r}: give the spec a params_key or a builder")
    if name in builtins and not override:
        raise ValueError(
            f"{name!r} is a built-in {kind}; choose another name or pass override=True"
        )
    if name in store and not override:
        raise ValueError(f"{kind} {name!r} is already registered; pass override=True to replace it")
    store[name] = spec
    return spec


def register_attack(spec: ComponentSpec, *, override: bool = False) -> ComponentSpec:
    """Register a user-defined attack. Returns the spec, so it can decorate a builder."""
    return _register_component(_ATTACKS, _catalog.ATTACKS, spec, "attack", override)


def register_defense(spec: ComponentSpec, *, override: bool = False) -> ComponentSpec:
    """Register a user-defined defense."""
    return _register_component(_DEFENSES, _catalog.DEFENSES, spec, "defense", override)


def register_provider(
    name: str,
    factory: Callable[[], Any],
    *,
    after: Optional[str] = None,
    before: Optional[str] = None,
    doc: str = "",
    override: bool = False,
) -> ProviderRegistration:
    """Register a provider factory and its chain placement.

    ``after``/``before`` name a slot of the built-in chain; give exactly one. With
    neither, the provider runs immediately before ``power`` (the last slot at which
    a provider can still influence the grid outcome of the same tick).
    """
    key = str(name).strip().lower()
    if after and before:
        raise ValueError(f"provider {key!r}: give after= or before=, not both")
    if key in _PROVIDERS and not override:
        raise ValueError(f"provider {key!r} is already registered; pass override=True to replace it")
    reg = ProviderRegistration(
        name=key, factory=factory,
        after=after, before=before if (after or before) else "power",
        doc=doc,
    )
    _PROVIDERS[key] = reg
    return reg


def register_qkd_protocol(spec: Any, *, override: bool = False) -> Any:
    """Register a user-defined QKD protocol (a
    :class:`~quam.quantum.qkd_protocols.ProtocolSpec`), selectable via
    ``params["qkd_protocol"]``."""
    from quam.quantum.qkd_protocols import register_protocol

    return register_protocol(spec, override=override)


# ---------------------------------------------------------------------------
# Lookup — user registrations take precedence only where they were allowed to
# override; otherwise the built-in catalog is authoritative.
# ---------------------------------------------------------------------------

def get_attack(name: str) -> ComponentSpec:
    key = str(name).strip().lower()
    if key in _ATTACKS:
        return _ATTACKS[key]
    return _catalog.attack_spec(key)


def get_defense(name: str) -> ComponentSpec:
    key = str(name).strip().lower()
    if key in _DEFENSES:
        return _DEFENSES[key]
    return _catalog.defense_spec(key)


def get_provider(name: str) -> ProviderRegistration:
    key = str(name).strip().lower()
    try:
        return _PROVIDERS[key]
    except KeyError:
        known = ", ".join(sorted(_PROVIDERS)) or "(none registered)"
        raise KeyError(f"unknown provider {name!r}; registered: {known}") from None


def attacks() -> Dict[str, ComponentSpec]:
    """Every attack, built-in and registered."""
    out = dict(_catalog.ATTACKS)
    out.update(_ATTACKS)
    return out


def defenses() -> Dict[str, ComponentSpec]:
    """Every defense, built-in and registered."""
    out = dict(_catalog.DEFENSES)
    out.update(_DEFENSES)
    return out


def providers() -> Dict[str, ProviderRegistration]:
    """Every registered user provider."""
    return dict(_PROVIDERS)


def qkd_protocols() -> Dict[str, Any]:
    """Every QKD protocol, built-in and registered, as ``key -> description``."""
    from quam.quantum.qkd_protocols import protocol_table

    return protocol_table()


def load_plugins(group: str = "quam.plugins", *, reload: bool = False) -> Tuple[str, ...]:
    """Import and run every ``quam.plugins`` entry point; return the names loaded.

    Each entry point must resolve to a zero-argument callable that performs its
    registrations. A plugin that raises is reported, not swallowed, but does not
    prevent the remaining plugins from loading.
    """
    global _PLUGINS_LOADED
    if _PLUGINS_LOADED and not reload:
        return ()
    try:
        from importlib.metadata import entry_points
    except ImportError:  # pragma: no cover - Python < 3.8
        return ()
    try:
        found = entry_points(group=group)
    except TypeError:  # pragma: no cover - Python 3.9 API shape
        found = entry_points().get(group, [])  # type: ignore[assignment]
    loaded, errors = [], []
    for ep in found:
        try:
            ep.load()()
            loaded.append(ep.name)
        except Exception as exc:  # noqa: BLE001 - report, don't abort the others
            errors.append(f"{ep.name}: {type(exc).__name__}: {exc}")
    _PLUGINS_LOADED = True
    if errors:
        import warnings

        warnings.warn("quam plugin(s) failed to load -- " + "; ".join(errors), RuntimeWarning,
                      stacklevel=2)
    return tuple(loaded)


def reset() -> None:
    """Drop every user registration (test hygiene; built-ins are untouched)."""
    global _PLUGINS_LOADED
    _ATTACKS.clear()
    _DEFENSES.clear()
    _PROVIDERS.clear()
    _PLUGINS_LOADED = False
    from quam.quantum.qkd_protocols import _CUSTOM

    _CUSTOM.clear()
