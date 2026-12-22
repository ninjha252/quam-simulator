QuAM in 5 minutes
=================

QuAM simulates a small group of microgrids whose controllers talk to each other over a communication network. That network can be protected by quantum key distribution, and it can be attacked. In this chapter you will build one scenario, run it, and read the answer it gives back.

In this chapter you will:

* Build a ``quam.Scenario`` and check it for problems.
* Run it and read the energy results.
* Tell which simulation backends actually ran.
* Save a scenario with its seed and confirm that the same seed gives the same result.

Everything here uses the default analytic models. You need no extra packages. Run each script from the the repository root directory, for example ``PYTHONPATH=. python3.11 docs/tutorials/snippets/ch01_step1.py``. The ``PYTHONPATH=.`` part is not needed if you installed QuAM with ``pip`` as described in :doc:`../install`.

Step 1: Build a scenario
------------------------

A ``Scenario`` is a plain description of what to simulate. Nothing runs when you create it. Only the fields you set are stored, and everything else keeps the simulator default. Here we name the scenario, fix the random seed, simulate 5 seconds and use 3 microgrids.

.. literalinclude:: snippets/ch01_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch01_step1.out
   :language: text

``to_dict()`` returns exactly what you set, nothing more. ``validate()`` returns a list of problems it can find before running. An empty list, shown here as a count of 0, means the model has what it needs. A scenario is immutable, so every ``with_...`` method you meet later returns a new scenario and leaves the old one unchanged.

Step 2: Run it
--------------

``run()`` steps the whole simulation and returns a ``Result``. Printing a result gives a one-line summary.

.. literalinclude:: snippets/ch01_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch01_step2.out
   :language: text

The summary shows the two headline energy numbers. ``served_kwh`` is the energy delivered to loads over the 5 simulated seconds. ``eens_kwh`` is the expected energy not served, the energy that loads asked for and did not get. Both are tiny here because 5 seconds is a very short horizon. The default horizon is 600 seconds.

Step 3: Read the result
-----------------------

A ``Result`` works like a dictionary and also has named properties for the common metrics. Both routes read the same data.

.. literalinclude:: snippets/ch01_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch01_step3.out
   :language: text

Each line answers a different question:

* ``eens_kwh`` is the energy not served (about 0.00058 kWh here).
* ``served_kwh`` is the energy served.
* ``n_ticks`` counts the simulation steps. A 5-second horizon with a 1-second step gives 5. Chapter 2 explains why.
* ``backend`` names the power model that really ran, either ``analytic`` or ``pandapower``.
* ``quantum_backend`` names the quantum model that really ran, either ``analytic`` or ``sequence``.

The last two report what ran, not what you asked for. Record them next to any number you publish, so a reader knows which model produced it.

Step 4: Save the scenario with its seed
---------------------------------------

QuAM draws every random number from the scenario seed. To make a result reproducible, store the scenario's ``to_dict()`` with the result. **Quiz:** before you run the next script, predict whether running the same scenario twice gives identical results, and whether changing the seed from 7 to 8 changes the EENS. The answer is at the end of the page (Answer 1).

.. literalinclude:: snippets/ch01_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch01_step4.out
   :language: text

The first output line is a small record you could write to disk. It holds the scenario, including its seed, and one result. Anyone with that line can rebuild the scenario and rerun it. Quantities that are undefined, such as a defense rate when no commands were forged, appear in ``to_dict()`` as ``None``. That keeps the dictionary JSON-safe, and it means two results can be compared with ``==``.

Answers
-------

**Answer 1.** The same seed gives an identical result: the script prints ``True`` for the repeat run, and the EENS is the same on both runs. Seed 8 gives a different result. The script prints ``False``, with EENS 0.000580 kWh for seed 7 and 0.000148 kWh for seed 8. The seed controls the random draws inside the models, so a single seed is one sample. For a statistical claim, repeat over several seeds with ``Scenario.batch``.

Where next
----------

Continue with :doc:`ch02_cosimulation_loop` to see what happens inside ``run()``. The :doc:`../quickstart`, :doc:`../scenarios` and the :doc:`../api/facade` page describe the ``Scenario`` and ``Result`` classes in full.
