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

Inside the layers
-----------------

Each diagram below shows one layer: what it reads from the shared state (left),
the models inside it (middle) and what it writes back (right). Dashed boxes are
optional models that a scenario switches on.

Power
~~~~~

.. figure:: _static/layers/layer_power.svg
   :alt: The power layer reads accepted commands, control quality, lost generation and load surges; runs control and dispatch, frequency dynamics, protection and an optional AC power flow; and writes served and shed load, frequency and its rate of change, bus voltages and line flows.
   :width: 100%

   The power layer. Attacks reach it only as a power imbalance (lost generation
   or a load surge), and accepted commands set a floor on the shed load.

Communication
~~~~~~~~~~~~~

.. figure:: _static/layers/layer_comms.svg
   :alt: The communication layer reads messages sent and the link error rate; routes each message class over the chosen layout with delay, jitter, queueing and loss, with an optional persistent queue and protocol frames; and writes delivered messages, control quality and link delay and loss.
   :width: 100%

   The communication layer. A high error rate on a quantum-secured hop lengthens
   the wait for key material, which is how an attack on a link reaches the
   control loop.

Quantum
~~~~~~~

.. figure:: _static/layers/layer_quantum.svg
   :alt: The quantum layer reads attacks on links and key use; models hardware, protocol, the link and a key pool per link, with an optional SeQUeNCe backend; and writes the error rate, fidelity, key rate and key pool level.
   :width: 100%

   The quantum layer. BB84 with decoy states is the reference protocol; other
   protocols can be selected for comparison.

Attacks and defenses
~~~~~~~~~~~~~~~~~~~~

.. figure:: _static/layers/layer_attdef.svg
   :alt: The attack layer injects forged, replayed and flooded messages, false readings and GPS spoofing, and disturbs the grid and the quantum links. The defense layer authenticates, checks and, for critical commands, uses shared signing or agreement, and writes accepted commands and allow and block counts.
   :width: 100%

   The attack and defense layers. Only commands that a defense accepts reach the
   power layer, and the counts of allowed and blocked messages are kept
   separately for attack and legitimate traffic.

Execution order
---------------

The diagram numbers the built-in execution order and groups the slots into domain lanes, so the lanes are not contiguous stages. Inspect
``quam.scenarios.runner.CHAIN_SLOTS`` for insertion anchors and
``build_providers`` for construction. The default provider chain is
in-process. The SeQUeNCe provider communicates with its separate worker; the
``ns3`` communication backend remains in-process.

The corresponding :doc:`tutorials/index` chapters end with small executable
examples. The :doc:`api/index` pages expose module and callable signatures.
