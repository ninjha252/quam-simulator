Design principles
=================

Compose domains through an explicit state contract
--------------------------------------------------

Providers read and write ``WorldState`` at fixed synchronization times. The
state separates grid, communications, quantum, and time-transfer outputs, with
``extra`` carrying additional contracts. This makes the boundary between a
submodel and the integrated experiment inspectable. A provider implements
``setup(scenario, rng)`` and ``step(world)``; ``teardown()`` is optional cleanup.

Treat order as part of the model
--------------------------------

The orchestrator calls providers in list order on every step. The scenario
runner assembles a more detailed chain than the conceptual layer diagram.
Threat injection, communication delivery, and admission decisions must occur
at the correct points for power to consume their effects. Extensions therefore
choose a named ``before`` or ``after`` anchor. Consult ``CHAIN_SLOTS`` rather
than assuming that package order determines execution order.

Select fidelity deliberately
----------------------------

Analytic models support cheap comparisons. Persistent packet queues represent
backlog across synchronization steps. AC flow adds bus and line quantities;
transient dynamics adds frequency evolution. These answer different questions.
Do not interpret an analytic run as evidence of AC convergence or a packet
queue run as validation against a live network simulator.

Separate model results from evidence
------------------------------------

A passing assertion establishes a property of a particular configuration.
Analytic identities, independent numerical integration, direct solver parity,
and empirical reference data provide different strengths of evidence. The
verification runner preserves ``SKIPPED`` and ``reference UNVERIFIED`` outcomes
instead of treating them as successful external validation.

Make experiments repeatable
---------------------------

``derive_rng`` supplies provider-specific seeded random streams. Record seeds,
backend choices, time steps, optional component settings, and software revision.
Use repeated seeds and confidence intervals when comparing stochastic outputs.
Non-finite or absent metrics need explicit treatment; their absence is not zero
physical harm. See :doc:`validation` for the implemented checks.
