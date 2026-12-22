Scenarios and the Result API
============================

``quam.Scenario`` is the fluent facade over ``run_scenario``. Constructor fields
include name, seed, horizon, time step, feeder, microgrid count, and coordination.
``with_power``, ``with_quantum``, and ``with_comms`` select layer settings.
``with_attack`` and ``with_defense`` use catalog names. ``with_params`` exposes
the raw parameter vocabulary; it performs a shallow merge, so replacing a
nested dictionary replaces that value rather than recursively combining it.

Builders return new scenarios. ``to_dict`` returns the runner's overrides
representation. ``from_dict`` folds unknown top-level keys into ``params``;
this convenience means a misspelled key is not automatically a schema error.
The YAML helpers require PyYAML. A facade scenario and a deployment spec are
different input formats; use ``run_deployment`` for the latter.

Preflight and execution
-----------------------

``validate()`` returns ``Issue`` objects with level, component, message, and
suggested fix. ``check()`` raises ``ValidationError`` for blocking errors and
returns the scenario otherwise. ``run()`` checks by default. Preflight covers
catalog requirements and conflicts; it is not a proof that every raw parameter
is meaningful or that optional dependencies actually executed.

The ``Result`` object implements the mapping interface over the summary.
``result["eens_kwh"]`` gives direct dictionary access, while
``result.eens_kwh`` supplies a convenience accessor with a default. Missing raw
keys raise ``KeyError``. Optional convenience accessors can return ``None``;
other convenience accessors return zero or an empty dictionary. Inspect the
raw result when absence matters.

Useful outputs
--------------

* ``served_kwh``, ``eens_kwh``, and ``eens_critical_kwh`` measure energy.
* ``mean_qber`` and ``mean_key_rate_bps`` summarize quantum links.
* ``comms_stats``, ``defense_kpis``, and ``threat_stats`` expose ledgers.
* ``stats("industroyer")`` retrieves that component's statistics dictionary.
* ``backend`` and ``quantum_backend`` report actual backend execution.
* ``freq_stats``, ``collapsed``, and ``t_collapse_s`` describe dynamics when present.

``to_json(path=None)`` returns JSON text; passing a path writes it.
``scalars()`` selects numeric top-level values and excludes booleans. Nested
ledgers therefore require separate handling. ``to_dict()`` preserves the full
summary. Extension providers are process-local objects and are not reproduced
by the plain scenario dictionary alone.

See :doc:`quickstart` for a complete executed Scenario/Result example and
:doc:`tutorials/analysis` for repeated-seed execution.
