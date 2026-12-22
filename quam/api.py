"""The public QuAM API: build a scenario, run it, read typed results.

QuAM's historical entry point is ``run_scenario({"params": {...}})`` — one flat
dict understood by thirty providers. It is precise and it is what every self-test
uses, so it stays exactly as it is. This module is a *facade* over it for people
who did not write the simulator::

    import quam

    result = (
        quam.Scenario(name="industroyer-vs-qds", horizon_s=600)
        .with_power(backend="solver", feeder="cigre_mv")
        .with_comms(backend="ns3")
        .with_quantum(protocol="six_state")
        .with_attack("industroyer", mode="iec104", start_s=120)
        .with_defense("qds")
        .run()
    )
    print(result.eens_kwh, result.freq_nadir_hz)

Three things the raw dict does not give you and this does:

**Discoverability.** ``with_attack``/``with_defense`` take catalog names, so the
option keys, defaults and citations are introspectable (``quam.describe_attack``)
instead of living in a provider's ``setup()``.

**A preflight.** Several components disable themselves *silently* when a
precondition is missing — arm ``fdi`` on the analytic power backend and the run
completes, green and meaningless, because the WLS estimator only exists on the
solver path. :meth:`Scenario.validate` reports those before you spend the compute.

**Composability.** A :class:`Scenario` is immutable; every ``with_*`` returns a new
one, so scenario variants can be built by transformation rather than by copying
dicts, and a base scenario can be shared safely across a sweep.

``Scenario.to_dict()`` returns exactly the overrides a hand-written
``run_scenario`` call would take, so the facade is always escapable: build with the
API, print the dict, and hand it to anything that expects the old shape.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from quam import catalog as _catalog
from quam.catalog import ComponentSpec, PRESENT

__all__ = [
    "Scenario", "Result", "Issue", "ValidationError",
    "run", "describe_attack", "describe_defense",
    "list_attacks", "list_defenses", "list_qkd_protocols",
]

#: Top-level :class:`~quam.core.config.ScenarioConfig` fields (everything else a
#: user sets lands in ``params``).
_TOP_FIELDS: Tuple[str, ...] = (
    "name", "seed", "horizon_s", "step_s", "feeder", "n_microgrids", "coordination",
)


class ValidationError(Exception):
    """Raised by :meth:`Scenario.check` when a scenario has blocking problems."""


@dataclass(frozen=True)
class Issue:
    """One preflight finding.

    ``level`` is ``"error"`` when the component would be silently inert (the run
    still finishes, so nothing else would tell you), or ``"warning"`` when it runs
    at reduced fidelity or the combination is merely suspicious.
    """

    level: str
    component: str
    message: str
    fix: str = ""

    def __str__(self) -> str:
        tail = f" Fix: {self.fix}" if self.fix else ""
        return f"[{self.level}] {self.component}: {self.message}{tail}"


class Result(Mapping):
    """A finished run: the raw summary dict plus typed accessors.

    Implements the mapping protocol, so anything that already consumes
    ``run_scenario``'s dict keeps working (``result["eens_kwh"]``, ``dict(result)``,
    ``**result``). The properties are conveniences over the same data, and return
    ``None`` rather than raising when a metric belongs to a layer the run did not
    enable (frequency-transient metrics on a steady-state run, for instance).
    """

    __slots__ = ("_summary", "scenario")

    def __init__(self, summary: Mapping[str, Any], scenario: Optional["Scenario"] = None) -> None:
        self._summary: Dict[str, Any] = dict(summary)
        self.scenario = scenario

    # -- mapping protocol ---------------------------------------------------
    def __getitem__(self, key: str) -> Any:
        return self._summary[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._summary)

    def __len__(self) -> int:
        return len(self._summary)

    # -- headline energy / power metrics ------------------------------------
    @property
    def name(self) -> str:
        return str(self._summary.get("name", ""))

    @property
    def eens_kwh(self) -> float:
        """Energy expected-not-served over the run — QuAM's primary harm metric."""
        return float(self._summary.get("eens_kwh", 0.0))

    @property
    def eens_critical_kwh(self) -> float:
        """The share of EENS that fell on *critical* load (the coordination gap)."""
        return float(self._summary.get("eens_critical_kwh", 0.0))

    @property
    def served_kwh(self) -> float:
        return float(self._summary.get("served_kwh", 0.0))

    @property
    def mean_freq_hz(self) -> float:
        return float(self._summary.get("mean_freq_hz", 0.0))

    # -- transient dynamics (present only with params["dynamics"]) ----------
    @property
    def freq_stats(self) -> Dict[str, Any]:
        return dict(self._summary.get("freq_stats", {}) or {})

    @property
    def freq_nadir_hz(self) -> Optional[float]:
        """Lowest frequency reached. ``None`` when absent or collapsed."""
        if self.collapsed:
            return None
        return _opt_float(self.freq_stats.get("freq_nadir_hz", self.freq_stats.get("nadir_hz")))

    @property
    def rocof_hz_s(self) -> Optional[float]:
        """Maximum rate of change of frequency over the run (``freq_max_rocof_hz_s``).

        This is the peak per-step ROCOF, not the 0.5 s windowed value, which stays in
        ``freq_stats["freq_rocof_05s_hz_s"]``. ``None`` on a steady-state run.
        """
        stats = self.freq_stats
        for key in ("freq_max_rocof_hz_s", "rocof_hz_s", "rocof"):
            if key in stats:
                return _opt_float(stats[key])
        return None

    @property
    def collapsed(self) -> bool:
        """Did the island trip IEEE-1547 UF2 and collapse?"""
        stats = self.freq_stats
        return bool(stats.get("collapsed") or stats.get("island_collapsed") or stats.get("uf2_trip"))

    @property
    def t_collapse_s(self) -> Optional[float]:
        """First physical collapse time, if any."""
        return _opt_float(self.freq_stats.get("t_collapse_s"))

    # -- quantum layer ------------------------------------------------------
    @property
    def mean_qber(self) -> float:
        return float(self._summary.get("mean_qber", 0.0))

    @property
    def mean_key_rate_bps(self) -> float:
        return float(self._summary.get("mean_key_rate_bps", 0.0))

    @property
    def qkd_protocol(self) -> str:
        return str(self._summary.get("qkd_protocol", "bb84"))

    # -- comms / control ----------------------------------------------------
    @property
    def mean_control_quality(self) -> float:
        return float(self._summary.get("mean_control_quality", 0.0))

    @property
    def comms_stats(self) -> Dict[str, Any]:
        return dict(self._summary.get("comms_stats", {}) or {})

    # -- defense / threat ledgers ------------------------------------------
    @property
    def defense_kpis(self) -> Dict[str, Any]:
        return dict(self._summary.get("defense_kpis", {}) or {})

    @property
    def threat_stats(self) -> Dict[str, Any]:
        return dict(self._summary.get("threat_stats", {}) or {})

    @property
    def false_allow_rate(self) -> Optional[float]:
        """Fraction of forged commands the defense admitted (the ROC headline)."""
        return _opt_float(self.defense_kpis.get("false_allow_rate"))

    # -- backends actually used (not what was requested) --------------------
    @property
    def backend(self) -> str:
        """``"pandapower"`` or ``"analytic"`` — what the power layer *actually* ran."""
        return str(self._summary.get("backend", "analytic"))

    @property
    def quantum_backend(self) -> str:
        """``"sequence"`` or ``"analytic"`` — what the quantum layer *actually* ran."""
        return str(self._summary.get("quantum_backend_actual", "analytic"))

    def stats(self, name: str) -> Dict[str, Any]:
        """A named per-component ledger, e.g. ``result.stats("qma")`` or ``"industroyer"``.

        Components that publish only into ``threat_stats`` (the incident attacks such
        as ``"industroyer2"`` or ``"ukraine2015"``) are found there when no top-level
        ``<name>_stats`` ledger exists.
        """
        key = name if name.endswith("_stats") else f"{name}_stats"
        found = self._summary.get(key)
        if not found:
            bare = name[:-len("_stats")] if name.endswith("_stats") else name
            found = (self._summary.get("threat_stats", {}) or {}).get(bare)
        return dict(found or {})

    # -- export -------------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        """The summary as plain data. Float NaN (an undefined rate, for example) becomes
        ``None`` at any depth, so the dict is JSON-safe and equal across identical runs."""
        return _nan_to_none(dict(self._summary))

    def to_json(self, path: Optional[str] = None, **kwargs: Any) -> str:
        kwargs.setdefault("indent", 2)
        kwargs.setdefault("default", str)
        text = json.dumps(self._summary, **kwargs)
        if path:
            with open(path, "w") as fh:
                fh.write(text)
        return text

    def scalars(self) -> Dict[str, float]:
        """Only the numeric top-level metrics — the columns of a results table."""
        return {k: float(v) for k, v in self._summary.items()
                if isinstance(v, (int, float)) and not isinstance(v, bool)}

    def __repr__(self) -> str:
        return (f"Result(name={self.name!r}, eens_kwh={self.eens_kwh:.4g}, "
                f"served_kwh={self.served_kwh:.4g}, backend={self.backend!r})")


def _nan_to_none(value: Any) -> Any:
    if isinstance(value, float):
        return None if value != value else value
    if isinstance(value, dict):
        return {k: _nan_to_none(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_nan_to_none(v) for v in value)
    return value


def _opt_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if out == out else None  # drop NaN


@dataclass(frozen=True)
class Scenario:
    """An immutable scenario description. Every ``with_*`` returns a new instance.

    Construct with the top-level fields you care about; everything else keeps the
    simulator's own defaults (``seed=7``, ``horizon_s=600``, ``n_microgrids=4``,
    ``coordination="centralized"``). Only fields you set are emitted, so
    ``Scenario.from_dict(d).to_dict() == d`` for any valid ``d``.
    """

    fields: Mapping[str, Any] = field(default_factory=dict)
    params: Mapping[str, Any] = field(default_factory=dict)
    #: ``(provider, anchor, "before"|"after")`` triples spliced into the chain.
    extensions: Tuple[Tuple[Any, str, str], ...] = ()

    def __init__(self, **top_fields: Any) -> None:
        unknown = set(top_fields) - set(_TOP_FIELDS)
        if unknown:
            raise TypeError(
                f"Scenario() got unexpected field(s) {sorted(unknown)}; "
                f"top-level fields are {', '.join(_TOP_FIELDS)}. "
                "Simulation knobs go through with_params() or a with_* method."
            )
        object.__setattr__(self, "fields", dict(top_fields))
        object.__setattr__(self, "params", {})
        object.__setattr__(self, "extensions", ())

    # -- internal ------------------------------------------------------------
    @classmethod
    def _make(cls, fields: Mapping[str, Any], params: Mapping[str, Any],
              extensions: Tuple[Tuple[Any, str, str], ...]) -> "Scenario":
        obj = cls.__new__(cls)
        object.__setattr__(obj, "fields", dict(fields))
        object.__setattr__(obj, "params", dict(params))
        object.__setattr__(obj, "extensions", tuple(extensions))
        return obj

    def _merged(self, **params: Any) -> "Scenario":
        clean = {k: v for k, v in params.items() if v is not None}
        return Scenario._make(self.fields, {**self.params, **clean}, self.extensions)

    # -- top-level fields ----------------------------------------------------
    def with_(self, **top_fields: Any) -> "Scenario":
        """Set top-level scenario fields (name, seed, horizon_s, …)."""
        unknown = set(top_fields) - set(_TOP_FIELDS)
        if unknown:
            raise TypeError(f"unknown scenario field(s) {sorted(unknown)}; "
                            f"valid: {', '.join(_TOP_FIELDS)}")
        merged = {**self.fields, **{k: v for k, v in top_fields.items() if v is not None}}
        return Scenario._make(merged, self.params, self.extensions)

    # -- layers --------------------------------------------------------------
    def with_power(self, backend: Optional[str] = None, *, feeder: Optional[str] = None,
                   n_microgrids: Optional[int] = None,
                   head_line_limit_mw: Optional[float] = None,
                   base_load_kw: Optional[float] = None,
                   ai_load_kw: Optional[float] = None,
                   critical_load_kw: Optional[float] = None) -> "Scenario":
        """Select the power backend and feeder.

        ``backend="solver"`` runs a pandapower AC power flow (needs the ``power``
        extra); ``"analytic"`` is the fast closed-form dispatch. The estimator-based
        threats and defenses (FDI, GPS spoof, QSTT, QCSN, QMA) exist only on the
        solver path.
        """
        out = self
        if feeder is not None or n_microgrids is not None:
            out = out.with_(feeder=feeder, n_microgrids=n_microgrids)
        return out._merged(power_backend=backend, head_line_limit_mw=head_line_limit_mw,
                           base_load_kw=base_load_kw, ai_load_kw=ai_load_kw,
                           critical_load_kw=critical_load_kw)

    def with_comms(self, backend: Optional[str] = None, *,
                   net_feeder: Optional[str] = None,
                   wire_protocols: Optional[Sequence[str]] = None) -> "Scenario":
        """Select the communication backend.

        ``backend="ns3"`` uses the persistent drop-tail packet queue whose backlog
        carries across ticks; ``"layered"`` (the default) is a memoryless per-tick
        closed form. Queueing-denial effects only appear on the ns-3 path.
        """
        return self._merged(comms_backend=backend, net_feeder=net_feeder,
                            wire_protocols=list(wire_protocols) if wire_protocols else None)

    def with_quantum(self, backend: Optional[str] = None, *,
                     protocol: Optional[str] = None,
                     distance_km: Optional[float] = None,
                     base_qber: Optional[float] = None,
                     noise_model: Optional[str] = None,
                     ghz_link: Optional[Any] = None,
                     ghz4_link: Optional[Any] = None,
                     entangle_link: Optional[Any] = None) -> "Scenario":
        """Select the quantum substrate and the QKD protocol.

        ``backend="sequence"`` runs a live BB84 co-simulation in the SeQUeNCe
        simulator (falls back to the analytic model if its venv is absent).
        ``protocol`` accepts any built-in (``bb84``, ``six_state``, ``b92``,
        ``e91``, ``sarg04``, ``cow``) or a key you registered with
        :func:`quam.register_qkd_protocol`.
        """
        return self._merged(quantum_backend=backend, qkd_protocol=protocol,
                            quantum_link_distance_km=distance_km,
                            quantum_base_qber=base_qber,
                            quantum_noise_model=noise_model,
                            quantum_ghz_link=ghz_link, quantum_ghz4_link=ghz4_link,
                            quantum_entangle_link=entangle_link)

    def with_dynamics(self, **options: Any) -> "Scenario":
        """Enable transient stability (swing equation, ROCOF, UFLS, IEEE 1547).

        Without this the power model is a per-tick steady-state snapshot and the
        physical attacks (MadIoT, Aurora) have no dynamic signature.
        """
        return self._merged(dynamics=dict(options) if options else {"enabled": True})

    # -- components ----------------------------------------------------------
    def with_attack(self, name: str, **options: Any) -> "Scenario":
        """Arm a built-in or registered attack. See :func:`list_attacks`."""
        return self._merged(**_spec(name, "attack").build(**options))

    def with_defense(self, name: str, **options: Any) -> "Scenario":
        """Arm a built-in or registered defense. See :func:`list_defenses`."""
        return self._merged(**_spec(name, "defense").build(**options))

    def with_params(self, *mappings: Mapping[str, Any], **params: Any) -> "Scenario":
        """Set raw ``params`` keys — the escape hatch to the full historical vocabulary."""
        merged: Dict[str, Any] = {}
        for m in mappings:
            merged.update(m)
        merged.update(params)
        return Scenario._make(self.fields, {**self.params, **merged}, self.extensions)

    def with_provider(self, provider: Any, *, after: Optional[str] = None,
                      before: Optional[str] = None) -> "Scenario":
        """Splice a user :class:`~quam.core.interfaces.Provider` into the chain.

        Give ``after=`` or ``before=`` naming a chain slot (see
        ``quam.scenarios.runner.CHAIN_SLOTS``); with neither, the provider runs
        immediately before ``power`` — the last point at which it can still
        influence the same tick's grid outcome.
        """
        if after and before:
            raise TypeError("with_provider: give after= or before=, not both")
        if isinstance(provider, str):
            from quam.registry import get_provider

            reg = get_provider(provider)
            provider, after, before = reg.build(), after or reg.after, before or reg.before
        anchor, position = (after, "after") if after else (before or "power", "before")
        ext = self.extensions + ((provider, anchor, position),)
        return Scenario._make(self.fields, self.params, ext)

    # -- serialisation -------------------------------------------------------
    def to_dict(self) -> Dict[str, Any]:
        """The exact ``overrides`` dict :func:`quam.scenarios.runner.run_scenario` takes."""
        out: Dict[str, Any] = dict(self.fields)
        if self.params:
            out["params"] = dict(self.params)
        return out

    @classmethod
    def from_dict(cls, overrides: Mapping[str, Any]) -> "Scenario":
        """Adopt an existing overrides dict (unknown top-level keys fold into params,
        exactly as :class:`~quam.core.config.ScenarioConfig` does)."""
        fields = {k: v for k, v in overrides.items() if k in _TOP_FIELDS}
        params = dict(overrides.get("params", {}) or {})
        params.update({k: v for k, v in overrides.items()
                       if k not in _TOP_FIELDS and k != "params"})
        return cls._make(fields, params, ())

    @classmethod
    def from_yaml(cls, path: str) -> "Scenario":
        import yaml  # optional dependency (`pip install quam-microgrid[yaml]`)

        with open(path, "r") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})

    def to_yaml(self, path: Optional[str] = None) -> str:
        import yaml

        text = yaml.safe_dump(self.to_dict(), sort_keys=False)
        if path:
            with open(path, "w") as fh:
                fh.write(text)
        return text

    # -- introspection -------------------------------------------------------
    def armed(self) -> Dict[str, ComponentSpec]:
        """Every attack and defense this scenario actually arms."""
        return _catalog.armed_components(self.params)

    def validate(self) -> List[Issue]:
        """Preflight: report components that would run inert, conflict, or lose fidelity.

        Returns a (possibly empty) list; :meth:`check` raises on the errors.
        """
        issues: List[Issue] = []
        armed = self.armed()
        effective = dict(self.params)
        effective.setdefault("power_backend", "analytic")
        effective.setdefault("comms_backend", "layered")
        effective.setdefault("quantum_backend", "analytic")

        for name, spec in sorted(armed.items()):
            for req in spec.requires:
                if req.satisfied_by(effective):
                    continue
                want = "set" if req.equals is PRESENT else repr(req.equals)
                issues.append(Issue(
                    level="error" if req.hard else "warning",
                    component=name,
                    message=(f"{'will be inert' if req.hard else 'runs at reduced fidelity'} "
                             f"because {req.describe()} (currently "
                             f"{effective.get(req.param)!r}) — {req.reason}"),
                    fix=f"add params[{req.param!r}] = {want}",
                ))
            for other in spec.conflicts:
                if other in armed:
                    issues.append(Issue(
                        level="error", component=name,
                        message=f"cannot be armed together with {other!r} — they write the "
                                "same measurement seam and would clobber each other",
                        fix=f"run {name!r} and {other!r} as separate scenarios",
                    ))
        seen = set()
        deduped = []
        for issue in issues:
            key = (issue.level, issue.component, issue.message)
            if key not in seen:
                seen.add(key)
                deduped.append(issue)
        return deduped

    def check(self) -> "Scenario":
        """Raise :class:`ValidationError` if :meth:`validate` found errors; else return self."""
        errors = [i for i in self.validate() if i.level == "error"]
        if errors:
            raise ValidationError(
                f"{len(errors)} blocking issue(s) in scenario "
                f"{self.fields.get('name', 'unnamed')!r}:\n  " + "\n  ".join(str(e) for e in errors)
            )
        return self

    def describe(self) -> str:
        """A human-readable summary of what this scenario runs."""
        f = self.fields
        p = self.params
        lines = [
            f"Scenario {f.get('name', 'baseline')!r}",
            f"  horizon   {f.get('horizon_s', 600.0)} s @ {f.get('step_s', 1.0)} s/step, "
            f"seed {f.get('seed', 7)}",
            f"  topology  {f.get('n_microgrids', 4)} microgrids, feeder "
            f"{f.get('feeder', 'ieee13')!r}, {f.get('coordination', 'centralized')} coordination",
            f"  backends  power={p.get('power_backend', 'analytic')} "
            f"comms={p.get('comms_backend', 'layered')} "
            f"quantum={p.get('quantum_backend', 'analytic')} "
            f"qkd={p.get('qkd_protocol', 'bb84')}",
        ]
        armed = self.armed()
        atk = sorted(n for n, s in armed.items() if s.kind == "attack")
        dfn = sorted(n for n, s in armed.items() if s.kind == "defense")
        lines.append(f"  attacks   {', '.join(atk) if atk else '(none)'}")
        lines.append(f"  defenses  {', '.join(dfn) if dfn else '(none)'}")
        if self.extensions:
            lines.append("  custom    " + ", ".join(
                f"{type(p_).__name__}@{pos} {anc}" for p_, anc, pos in self.extensions))
        for issue in self.validate():
            lines.append(f"  ! {issue}")
        return "\n".join(lines)

    # -- execution -----------------------------------------------------------
    def run(self, *, validate: bool = True) -> Result:
        """Run the scenario once and return a :class:`Result`.

        ``validate=True`` (the default) raises on blocking issues rather than
        producing a green, meaningless run; pass ``validate=False`` to run anyway.
        """
        from quam.scenarios.runner import run_scenario

        if validate:
            self.check()
        summary = run_scenario(self.to_dict(), extensions=self.extensions or None)
        return Result(summary, self)

    def batch(self, seeds: Iterable[int] = range(1, 9), *, validate: bool = True,
              **kwargs: Any) -> Any:
        """Multi-seed batch with mean ± Student-t confidence intervals.

        Delegates to :func:`quam.analysis.run_batch`; returns its ``BatchResult``.
        """
        from quam.analysis import run_batch

        if validate:
            self.check()
        return run_batch(self.to_dict(), seeds=list(seeds), **kwargs)

    def sweep(self, param: str, values: Sequence[Any], *, seeds: Iterable[int] = range(1, 5),
              validate: bool = True, **kwargs: Any) -> Any:
        """Sensitivity curve over one param path. Delegates to :func:`quam.analysis.sweep`."""
        from quam.analysis import sweep as _sweep

        if validate:
            self.check()
        return _sweep(self.to_dict(), param, list(values), seeds=list(seeds), **kwargs)

    def __repr__(self) -> str:
        armed = self.armed()
        return (f"Scenario(name={self.fields.get('name', 'baseline')!r}, "
                f"attacks={sorted(n for n, s in armed.items() if s.kind == 'attack')}, "
                f"defenses={sorted(n for n, s in armed.items() if s.kind == 'defense')})")


def _spec(name: str, kind: str) -> ComponentSpec:
    from quam.registry import get_attack, get_defense

    return get_attack(name) if kind == "attack" else get_defense(name)


# ---------------------------------------------------------------------------
# Module-level conveniences
# ---------------------------------------------------------------------------

def run(overrides: Mapping[str, Any], *, validate: bool = False) -> Result:
    """Run a raw overrides dict and wrap the summary in a :class:`Result`."""
    return Scenario.from_dict(overrides).run(validate=validate)


def list_attacks() -> Dict[str, str]:
    """Every available attack, name -> one-line summary."""
    from quam.registry import attacks

    return {n: s.summary for n, s in sorted(attacks().items())}


def list_defenses() -> Dict[str, str]:
    """Every available defense, name -> one-line summary."""
    from quam.registry import defenses

    return {n: s.summary for n, s in sorted(defenses().items())}


def list_qkd_protocols() -> Dict[str, Any]:
    """Every QKD protocol, built-in and registered, with its cited parameters."""
    from quam.registry import qkd_protocols

    return qkd_protocols()


def describe_attack(name: str) -> Dict[str, Any]:
    """Full machine-readable description of an attack (options, defaults, citation)."""
    return _spec(name, "attack").to_dict()


def describe_defense(name: str) -> Dict[str, Any]:
    """Full machine-readable description of a defense."""
    return _spec(name, "defense").to_dict()
