Architecture
============

The facade translates a research configuration into a provider chain. The
kernel synchronizes that chain; providers exchange boundary values through
``WorldState``; the metric collector summarizes the resulting trajectory.
Deployment specs compile into the same scenario configuration contract.
Analysis calls the runners repeatedly rather than defining a second simulator.

.. image:: _static/architecture.svg
   :alt: QuAM compiles scenario inputs into a common configuration, executes 31 ordered provider slots across six domain lanes around a shared-state simulation kernel, and collects results for analysis that re-runs the same runner.
   :width: 100%

Layers and responsibilities
---------------------------

* **Core kernel and orchestrator:** configuration, clocks, seeded random streams,
  ordered execution, and shared state.
* **Quantum:** link error, fidelity, key generation and pools, with analytic and
  optional SeQUeNCe providers.
* **Protocol primitives:** message classes and protocol hooks, quantum command
  signatures, threshold and measurement authentication mechanisms.
* **Communications:** topology, routing and message delivery, latency classes,
  congestion, and optional persistent packet queues. ``quam.net`` builds the
  composable graph; ``quam.comms`` models its communication behavior.
* **Power:** dispatch, energy accounting, optional AC solver and estimation,
  primary and secondary control, frequency dynamics, and safety trips.
* **Threats:** configured perturbations to messages, measurements, quantum links,
  and physical supply or demand.
* **Defenses:** admission, authentication, accepted control intent, and separate
  counters for legitimate and attack traffic.
* **Crypto and privacy:** costed classical protection and confidentiality ledgers;
  traffic observation scopes and inference on visible metadata.
* **Deployment specs:** structured feeders, microgrids, DER portfolios, and
  communication architecture compiled into a scenario.
* **Analysis and verification:** multi-seed summaries, sweeps, scale fixtures,
  correctness checks, and runtime measurement.

The diagram numbers the built-in execution order and groups the slots into domain lanes, so the lanes are not contiguous stages. Inspect
``quam.scenarios.runner.CHAIN_SLOTS`` for insertion anchors and
``build_providers`` for construction. The default provider chain is
in-process. The SeQUeNCe provider communicates with its separate worker; the
``ns3`` communication backend remains in-process.

The corresponding :doc:`tutorials/index` chapters end with small executable
examples. The :doc:`api/index` pages expose module and callable signatures.
