Threat injection
================

``quam.threats`` contains parameterized mechanisms for message injection,
congestion, measurement manipulation, quantum-channel disturbance, and physical
supply or demand changes. Names and supported options come from the component
catalog. Use ``describe_attack`` before configuring a threat rather than
assuming an option shared by one attack also applies to another. See
:doc:`../attacks-and-defenses` for the full list of built-in names.

Some attacks require specific backends or optional layers. An estimator attack
cannot establish an estimator effect on a purely analytic power run. A packet
flood study needs a delivery model that represents the intended congestion.
The facade's preflight reports required settings and conflicts; keep validation
enabled during model construction.

The example enables Industroyer IEC-104 behavior, transient dynamics, and the
persistent communication model. It runs five simulated seconds and prints the
attack ledger keys. This shows how to arm and inspect a mechanism, not a claim
that this horizon or configuration reproduces a historical event. To quantify
harm, compare against the same physical scenario without the attack and inspect
both attack activity and energy or frequency outcomes.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/threats.txt
   :language: python
