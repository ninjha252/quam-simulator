Overview
========

A microgrid controller depends on measurements, commands, communication links,
and available power. QuAM couples those domains so a change in message delivery
or authentication can affect served energy. A researcher can compare a baseline,
an attacked system, and a defended system while holding the seed and physical
configuration constant.

The principal outputs include energy not served in kWh, served energy, quantum
bit error rate, secret-key rate, message delivery counters, and defense admission
statistics. With transient dynamics enabled, frequency and collapse statistics
become available. A metric's presence depends on the enabled providers; an empty
ledger is not evidence that a mechanism was exercised.

Scope
-----

The simulator offers analytic power dispatch and optional pandapower AC power
flow, a separate transient frequency model, analytic and SeQUeNCe-backed quantum
providers, protocol-aware communications, threat injection, authentication and
control gates, privacy observations, deployment descriptions, and statistical
analysis. The hybrid HTTP and NER packet use case combines XML leaf
classification with selectable protection modes.

The communications backend named ``ns3`` is an ns-3-informed, in-process packet
model with persistent queues. It is not a live ns-3 link. A live ns-3 link is
future work. The SeQUeNCe-backed quantum provider uses a separate Python 3.12
environment; installing the main simulator does not supply that environment.

Limits
------

QuAM does not certify equipment, establish a deployment's safety, or replace
an electromagnetic transient or protection coordination study. Its quantum
protocol rate curves and crypto cost ledgers have different abstraction levels
from their physical or cryptographic counterparts. In particular, the analytic
QKD model does not evolve quantum states, and the PQC cost model does not
implement lattice cryptography. Read the module-specific limitations before
interpreting a comparison as a claim about hardware.

Implementation anchors: ``quam.api``, ``quam.scenarios.runner``,
``quam.power``, ``quam.quantum``, ``quam.comms``, and ``quam.hybrid``.
