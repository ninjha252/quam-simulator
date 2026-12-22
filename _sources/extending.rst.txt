Extending the simulator
=======================

The registry separates component configuration from execution. A
``ComponentSpec`` gives an attack or defense its name, description, options,
requirements, and parameter builder. Registering a spec makes it discoverable;
it does not automatically add a provider with physical behavior.

``register_attack`` and ``register_defense`` accept specs of the corresponding
kind. Built-in or existing names cannot be replaced without ``override=True``.
``register_provider`` accepts a factory plus a chain anchor. Give ``before`` or
``after``, not both; the default is immediately before ``power``. A provider
must implement setup and step, with cleanup inherited from ``Provider`` where
appropriate. ``Scenario.with_provider`` includes it in a run.

``register_qkd_protocol`` takes a ``ProtocolSpec`` containing the curve's key,
threshold, sifting efficiency, family, distance class, and citation. Its optional
``executable`` descriptor connects supported definitions to the worker protocol
path. An analytic curve registration alone does not implement a new physical
SeQUeNCe protocol.

Plugins can advertise a ``quam.plugins`` entry point whose target is a
zero-argument callable performing registrations. ``load_plugins()`` discovers
and invokes those callables, caches that loading occurred, and warns about
failures while attempting the remaining entries. Registrations apply to the
current process. The entry-point declaration and installation are left to the
plugin project; this example registers directly without installation.

The executed example below registers configuration-only attack and defense
specs, a provider that counts ticks, and an illustrative analytic QKD curve.
The curve's parameters are examples, not published calibration values. It
prints ``example_qkd``. Run it in a fresh process because duplicate registrations
are rejected.


Run from the repository root with Python 3.11.

.. literalinclude:: examples/extending.txt
   :language: python
