The co-simulation loop
======================

Every QuAM run is a loop. A clock advances in fixed steps, and at each step a chain of providers takes its turn: quantum links, communications, attacks, defenses and power. Each provider reads and writes one shared object called the world state. This chapter opens up that loop.

.. figure:: ../_static/architecture.svg
   :alt: QuAM compiles scenario inputs into a common configuration, executes 31 ordered provider slots across six domain lanes around a shared-state simulation kernel, and collects results for analysis that re-runs the same runner.
   :width: 100%

   The QuAM layers. This is a schematic diagram, not the output of a run.

In this chapter you will:

* Work out how many ticks a run has from its horizon and step.
* Write a provider that records the clock and run it through the orchestrator.
* Watch the world state change from an ``on_step`` callback.
* List the provider chain of a default scenario.
* Add your own provider to a full run.

Step 1: Horizon, step and ticks
-------------------------------

A ``ScenarioConfig`` holds the horizon (how long to simulate) and the step (the time between ticks). The number of ticks, ``n_steps``, is ``int(round(horizon_s / step_s))``.

**Quiz 1:** with a horizon of 3 s and a step of 1 s, how many ticks run, and at which times? Write down your answer, then continue. Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch02_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch02_step1.out
   :language: text

A horizon of 10 s and a step of 2 s gives 5 ticks, as you would expect. With a step of 4 s the ratio is 2.5, and Python's ``round`` sends 2.5 to 2, so you get 2 ticks. Choose a step that divides the horizon evenly if you care about the exact count.

Step 2: A provider that records the clock
-----------------------------------------

A provider is any class with a ``name``, a ``setup`` method that runs once, and a ``step`` method that runs at every tick. The ``Orchestrator`` calls ``setup`` for each provider, then runs the tick loop. This provider does nothing except write down the simulation time it sees.

.. literalinclude:: snippets/ch02_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch02_step2.out
   :language: text

The recorded times are ``[0, 1, 2]``. The clock starts at zero and the provider is called at ``i * step_s``. The horizon itself is not a tick, so a 3-second run never sees t = 3.

Step 3: Watch the world state with ``on_step``
----------------------------------------------

Providers communicate through the ``WorldState``. It has a ``clock`` and one section per layer, such as ``grid`` for power, ``comms`` for the network and ``quantum`` for links. After all providers have run in a tick, the orchestrator calls an optional ``on_step`` callback. It is the right place to observe the world without changing it. This example has one provider that lowers the grid frequency by 0.02 Hz each tick.

.. literalinclude:: snippets/ch02_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch02_step3.out
   :language: text

The callback sees the frequency after the provider has acted, so the first line already shows 59.98 Hz and not the starting 60.00 Hz. If you want to see a value as it was before a provider changed it, read it inside a provider that runs earlier in the chain.

Step 4: The provider chain of a real run
----------------------------------------

``Scenario.run()`` builds the full chain for you. ``build_providers`` returns that chain, in execution order, for the default backends. Most providers do nothing until you switch on the matching feature, for example an attack.

.. literalinclude:: snippets/ch02_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch02_step4.out
   :language: text

Order matters. ``quantum`` runs first, so key rates are known before ``comms`` delivers messages. The threat and defense providers sit between ``comms`` and ``power``, so an accepted or rejected command affects the same tick's power dispatch. ``power`` runs last.

The second list holds the names you pass as ``after=`` or ``before=`` when you add a provider. They are close to, but not always the same as, the provider names above (the chain has ``defense`` where the anchor is ``policy_defense``). ``with_provider`` accepts either spelling, so ``after="defense"`` and ``after="policy_defense"`` place the provider in the same spot. Use the second list when you want the canonical names.

Step 5: Add a provider to a full run
------------------------------------

``Scenario.with_provider`` splices your provider into the chain. Without ``after`` or ``before`` it runs just before ``power``. Here the probe runs right after ``comms`` and reads the control quality that the network layer just wrote. Control quality is a number between 0 and 1 that says how well a microgrid's control messages are arriving.

.. literalinclude:: snippets/ch02_step5.py
   :language: python

Output:

.. literalinclude:: snippets/ch02_step5.out
   :language: text

Control quality stays near 0.994 on this healthy network. The probe changed nothing, and the run still reports 4 ticks. Chapter 4 uses the same trick to watch a network under attack, and chapter 8 builds a provider that does more than observe.

Answers
-------

**Answer 1.** Three ticks, at t = 0, 1 and 2 seconds. Step 2 prints ``[0, 1, 2]``. The run ends at the horizon without executing a tick there.

Where next
----------

Continue with :doc:`ch03_power`. The :doc:`core kernel tutorial <core>` covers the same loop in reference form, and the :doc:`../api/core` page lists the classes.
