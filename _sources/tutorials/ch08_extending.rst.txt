Extending QuAM
==============

QuAM lets you add your own components without editing its source: a provider that acts on the world each tick, an attack that you can arm by name, and a QKD protocol the quantum layer can run. This chapter builds one of each, with small examples.

.. figure:: ../_static/tutorials/ch08_sensor_dropout.png
   :alt: EENS and mean control quality against the dropout rate of the custom attack
   :width: 80%

   EENS and mean control quality for the custom attack of this chapter at dropout rates from 0 to 0.6 (Step 3 scenario). Generated from real runs with ``python docs/tutorials/snippets/make_figures.py ch08_sensor_dropout`` (from the repository root).

In this chapter you will:

* Write a ``Provider`` subclass.
* Register it as an attack with a ``ComponentSpec``.
* Run it by name and read the statistics it publishes.
* Register a QKD protocol with a ``ProtocolSpec``.

Each snippet runs in a fresh process. Registrations are global and registering the same name twice raises an error, so a name that you register in one script cannot be registered again in the same Python session.

Step 1: Write a provider
------------------------

A provider is a class with a ``name``, an optional ``setup(scenario, rng)`` that runs once, and a ``step(world)`` that runs every tick. The ``SensorDropout`` provider below sets the delivered quality of random control links to zero. It reads its options from ``scenario.params["sensor_dropout"]`` and publishes a small ledger under ``world.extra["threat_stats"]``, which the result exposes as ``result.threat_stats``.

.. literalinclude:: snippets/ch08_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch08_step1.out
   :language: text

Nothing has run yet. The script only confirms what the class defines.

Step 2: Register it as an attack
--------------------------------

A ``ComponentSpec`` describes the attack: its name, its kind, the key it reads in the scenario parameters, a one-line summary and its options with defaults. ``register_attack`` makes it visible to ``list_attacks`` and ``describe_attack``, which is what Chapter 6 used. ``register_provider`` says where the provider sits in the chain, here after the comms layer so that it sees the delivered control quality.

.. literalinclude:: snippets/ch08_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch08_step2.out
   :language: text

Step 3: Run it by name
----------------------

Once registered, ``with_attack("sensor_dropout", rate=...)`` arms the attack and ``with_provider("sensor_dropout")`` attaches the provider by name. The script runs the same scenario with no attack and with three dropout rates.

**Quiz 1:** as the dropout rate goes up, which two numbers move, and in which direction? Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch08_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch08_step3.out
   :language: text

The ledger the provider published is available as ``result.threat_stats["sensor_dropout"]``, so the number of dropped links is printed next to the effect.

Step 4: Register a QKD protocol
-------------------------------

``register_qkd_protocol`` takes a ``ProtocolSpec``. The analytic backend needs only the abort threshold and the sifting efficiency to model the key rate. The values below are made up for this page and do not describe a published protocol. The script runs BB84 and the new protocol on the same link.

**Quiz 2:** the new protocol has a sifting efficiency of 0.40 and BB84 has 0.50. Will its QBER be different from BB84's? Answer 2 is at the end of the page.

.. literalinclude:: snippets/ch08_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch08_step4.out
   :language: text

Step 5 (optional): An executable protocol
-----------------------------------------

A protocol can also be executable, which means the SeQUeNCe worker runs its actual steps instead of an analytic curve. The example script ``examples/register_and_run_qkd_protocol.py`` registers one and runs it. It needs the SeQUeNCe worker environment, so the automatic checks skip this step when the worker is missing.

.. literalinclude:: snippets/ch08_step5.py
   :language: python

Answers
-------

**Answer 1.** The EENS rises (0.0536, 0.0994 and 0.1387 kWh, against 0.0009 kWh with no attack) and the mean control quality falls (0.911, 0.663 and 0.414, against 0.994).

**Answer 2.** No. Both show a QBER of 0.0340. In the analytic model the QBER comes from the hardware, and the protocol changes the abort threshold and the key rate, which falls from 663.2 to 454.0 bit/s.

Where next
----------

This is the last chapter. The :doc:`../extending` page and the :doc:`../api/index` have the full list of extension points.
