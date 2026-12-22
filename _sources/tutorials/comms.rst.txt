Communications and topology
===========================

``quam.net`` represents nodes and links and builds networked microgrid
layouts. ``quam.comms`` represents messages, routes, delivery states, and
communication providers. Coordination can be centralized, decentralized, or
consensus-based. A communication size tier controls modeled device density;
it is distinct from a deployment's electrical feeder.

``layered`` computes per-tick delivery with latency classes and congestion.
``ns3`` selects an ns-3-informed, in-process persistent packet queue. Queue
backlog can carry across ticks and change recovery-channel availability under
load. This backend does not launch ns-3 or communicate with a live ns-3 process.
A live ns-3 link is future work.

Read ``result.comms_stats`` for on-time delivery, late delivery, loss,
congestion drops, and other counters. A short baseline is not a congestion
stress test. The example runs both backend selections and prints the ledger
keys, demonstrating the common results interface. To study denial, configure
traffic intensity, priority, routes, and deadlines explicitly and compare
identical seeds across backends.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/comms.txt
   :language: python
