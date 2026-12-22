Comms layer
===========

Microgrid controllers coordinate by exchanging messages, and those messages travel over a network that can be slow, lossy or flooded. The comms layer models that delivery. In this chapter you will compare its two backends, change a delay-related setting, and flood the network to see what breaks first.

.. figure:: ../_static/tutorials/ch04_flood_trace.png
   :alt: Cumulative drops and peak queue delay per tick during a protocol flood
   :width: 80%

   Congestion drops, random link loss and peak queue delay at each tick of a flood that starts at t = 2 s. Generated from a real run with ``python docs/tutorials/snippets/make_figures.py ch04_flood_trace`` (from the repository root).

In this chapter you will:

* Read the delivery counters in ``comms_stats``.
* Switch from the default ``layered`` backend to the ``ns3`` backend and see what changes.
* Change a real delay setting (jitter).
* Add a ``protocol_flood`` attack and compare on-time delivery, loss and queueing delay.
* Resize the queue and watch the delay ceiling move.

Step 1: The default backend
---------------------------

The default ``layered`` backend routes each message over a network built from the microgrid layout. It adds latency and random loss on each hop. ``comms_stats`` summarizes what happened to the messages.

.. literalinclude:: snippets/ch04_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch04_step1.out
   :language: text

Of the messages that finished their trip, 163 arrived on time, none arrived late, and 2 were lost to random link loss. Another 52 were still in flight when the run ended. The congestion and queue counters are all zero, because this backend has no queues: each tick is computed on its own. ``delivered_fraction`` is the share of resolved messages that arrived (163 of 165, or 0.988). ``mean_queue_delay_ms`` averages delivered messages only, and ``mean_queue_delay_with_drops_ms`` also counts congestion-dropped messages at the queue delay they were priced at when dropped. Step 4 shows why the difference matters.

Step 2: The ns3 backend
-----------------------

The ``ns3`` backend keeps a packet queue on every link, and the backlog carries from one tick to the next. It is an in-process model informed by ns-3 queueing defaults. It is not a live ns-3 simulation and does not talk to an ns-3 process. Because it keeps queues, it can show denial effects that a memoryless model cannot.

.. literalinclude:: snippets/ch04_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch04_step2.out
   :language: text

The delivery counts match the layered backend, since the traffic is light. The difference is in the queue figures. Mean queue delay is 20.82 ms, and the busiest link runs at 4.2 percent utilization (``max_link_rho``). The ``ns3`` ledger from ``result.stats("ns3")`` adds the backlog: 11260 bytes still queued across 11 links, and a peak queue delay of 42.24 ms on the worst link.

Step 3: Change a delay setting
------------------------------

The base latency and loss of each link come from the network layout and the link type, and this scenario interface has no setting for them. What it can set are the jitter and the queue. Jitter adds random delay on every hop, and ``scale`` multiplies its size. It is switched on through ``with_params``.

.. literalinclude:: snippets/ch04_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch04_step3.out
   :language: text

Mean jitter rises from 0 to 5.58 ms at scale 1, and to 27.89 ms at scale 5. Delivery does not change: in this run no message was pushed past its deadline, so all 163 still count as on time. Jitter only shows up in the delivery counts once it does.

Step 4: Flood the network
-------------------------

The ``protocol_flood`` attack sends bursts of large messages over the links that carry the controllers' coordination traffic. The attack models a botnet on the control backbone. Every pair of microgrid control gateways exchanges 20 large flood messages per tick (256 kB each by default) starting at t = 1 s. We compare the calm run with the flooded one on the ``ns3`` backend.

**Quiz 1:** under the flood, which moves first, loss or queueing delay? Think about both the random loss counter and the drop counter for congestion. Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch04_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch04_step4.out
   :language: text

On-time deliveries fall from 163 to 70, and 372 messages are dropped because queues were full. No message arrives late in this run. The excess messages are dropped instead. Random loss moves from 2 to 4, which is small next to the congestion drops. The mean queue delay actually falls from 20.82 ms to 9.38 ms. ``mean_queue_delay_ms`` is taken only over messages that were delivered, so messages dropped at a full queue never enter it. Two other keys in ``comms_stats`` show the flood: ``delivered_fraction``, the share of resolved messages that arrived, falls from 0.988 to 0.157, and ``mean_queue_delay_with_drops_ms`` also counts each congestion-dropped message at the queue delay it was priced at when it was dropped, and rises from 20.82 ms to 1228.63 ms. The peak queue delay in the ``ns3`` ledger jumps from 42.24 ms to 1200 ms.

Step 5: See it tick by tick
---------------------------

Totals hide the order of events. This script adds a provider after ``comms`` that records the counters at each tick. The flood now starts at t = 2 s.

.. literalinclude:: snippets/ch04_step5.py
   :language: python

Output:

.. literalinclude:: snippets/ch04_step5.out
   :language: text

Through t = 2 s the numbers are the calm baseline: peak delay 26.4 ms and no congestion drops. The attack provider runs after ``comms`` in the chain, so the messages it injects at t = 2 s only reach the queues in the next tick. At t = 3 s the peak queue delay jumps to 1200 ms and the first 94 congestion drops (messages) appear in the same tick. The delay then stays at 1200 ms and the drops keep growing, while random loss rises only from 2 to 4 over the whole flood.

Step 6: Resize the queue
------------------------

The ``ns3`` backend has a drop-tail buffer of 100 packets per link by default. ``buffer_packets`` changes its size. A smaller buffer cannot hold as many packets, so a packet never waits as long.

.. literalinclude:: snippets/ch04_step6.py
   :language: python

Output:

.. literalinclude:: snippets/ch04_step6.out
   :language: text

Shrinking the buffer from 100 to 10 packets cuts the peak queue delay from 1200 ms to 120 ms, and the congestion drops barely change (372 against 374). Under a flood this heavy, a short queue costs almost nothing in deliveries and keeps delay low. A deep queue only lets the delay grow until the buffer is full.

Answers
-------

**Answer 1.** Queueing delay and congestion loss move together, and random loss barely moves. The tick-by-tick run in Step 5 shows no congestion drops and a peak delay of 26.4 ms at t = 2 s, then 94 congestion drops and a 1200 ms peak delay at t = 3 s. The random link loss counter stays at 2 through that jump. The flood's loss shows up as congestion drops, which is the ``dropped_congestion`` counter, not ``dropped_loss``. Mean control quality (``mean_control_quality``) also stays flat through the flood, at 0.994 in both runs. It is computed from the network topology, expected latency, link loss and QKD error rate, not from which messages were delivered, so a flood does not move it. Use ``delivered_fraction`` and the setpoint counters in ``setpoint_stats`` instead. Do not read ``mean_queue_delay_ms`` as a flood indicator: it averages delivered messages only and fell, while the peak queue delay in the ``ns3`` ledger rose from 42.24 to 1200 ms. ``delivered_fraction`` and ``mean_queue_delay_with_drops_ms`` do move with the flood.

Where next
----------

Continue with :doc:`ch05_quantum`. The :doc:`comms layer reference <comms>` and the :doc:`../api/comms` page describe the providers and the message types.
