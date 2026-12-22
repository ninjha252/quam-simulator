Power layer
===========

The power layer decides how much of each microgrid's demand gets served at every tick. The default analytic model is a fast energy balance with no network equations. An optional pandapower backend solves an AC power flow and adds bus voltages. In this chapter you will push demand above what the generation can supply and watch where the unserved energy goes.

.. figure:: ../_static/tutorials/ch03_load_sweep.png
   :alt: Served and shed power against total demand for three microgrids
   :width: 80%

   Mean served and shed power against total demand, from the sweep in Step 2. Generated from a real run with ``python docs/tutorials/snippets/make_figures.py ch03_load_sweep`` (from the repository root).

In this chapter you will:

* Set the load of a three-microgrid scenario.
* Sweep the load and compare total EENS with critical-load EENS.
* Read frequency statistics from the transient model.
* Read the per-microgrid dispatch (served and shed power) that a run produces.
* Load a microgrid from a JSON archetype file.

Step 1: Three microgrids with explicit loads
--------------------------------------------

``with_power`` selects the backend and sets the load. ``base_load_kw`` is the load of each microgrid, and ``critical_load_kw`` is the part of it that must be kept on last. Here each of the 3 microgrids has a 100 kW load of which 30 kW is critical.

.. literalinclude:: snippets/ch03_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch03_step1.out
   :language: text

Mean served power is 335.65 kW, a little more than the 300 kW of base load. The default scenario also carries an AI-compute load of about 36 kW, so the total demand is about 336 kW and 0.35 kW of it is shed. The critical EENS is zero, which means the critical loads were always served.

Step 2: Sweep the load
----------------------

Now raise the base load and watch served energy, EENS and critical EENS. The critical load is kept at 30 percent of the base. The demand column is the sum of mean served and mean shed power, both read from the result.

**Quiz 1:** at what total demand does served power stop growing, and does critical EENS become nonzero before or after that point? Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch03_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch03_step2.out
   :language: text

Served power rises with demand until it reaches 612 kW, then stays flat. That is the supply limit of the three microgrids in this model. Above it, every extra kilowatt of demand becomes unserved energy, so EENS grows in a straight line. Critical EENS stays at zero for a long stretch because the dispatch sheds ordinary loads first. It becomes nonzero only once the critical load alone (3 x 0.3 x the base load) no longer fits inside 612 kW, which happens between base loads of 650 and 700 kW here.

Step 3: Frequency statistics
----------------------------

``with_dynamics`` turns on a transient frequency model. It can apply disturbances at chosen times: ``island`` cuts the microgrids off from the main grid, and ``gen_trip`` removes generation. The result then carries ``freq_stats`` (all frequency numbers) and shortcuts such as ``freq_nadir_hz``, the lowest frequency reached. ``freq_nadir_hz`` is ``None`` when the island collapses. ``rocof_hz_s`` returns the maximum rate of change of frequency (ROCOF) over the run. The 0.5 s windowed value is in ``freq_stats["freq_rocof_05s_hz_s"]``.

.. literalinclude:: snippets/ch03_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch03_step3.out
   :language: text

While the microgrids stay connected to the main grid, losing 200 kW of generation barely moves the frequency: the nadir is 59.9387 Hz, the same as with no disturbance. Once the microgrids are islanded the same kind of event matters. Islanding alone drops the frequency to 59.06 Hz and takes the model to stage 1 of its under-frequency load shedding (UFLS). Losing 100 kW as well pushes the nadir to 57.49 Hz, and losing 200 kW collapses the island.

Step 4: Per-microgrid dispatch
------------------------------

The result holds only run-wide averages for dispatch (``mean_served_kw`` and ``mean_shed_kw``). The per-microgrid numbers live in the world state, in ``world.grid.served_kw``, ``shed_kw`` and ``shed_critical_kw``. You can read them with a small provider placed after ``power``, the same technique as chapter 2. This run uses 800 kW per microgrid, well above supply.

.. literalinclude:: snippets/ch03_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch03_step4.out
   :language: text

Each microgrid serves between 203 and 205 kW and sheds between 607 and 609 kW. The critical shed column is not zero, because 3 x 240 kW of critical load is more than the total supply, so all three microgrids lose some critical load. The three microgrids share the shortage almost evenly.

Step 5: Load an archetype from JSON
-----------------------------------

A scenario can be stored as a JSON file and loaded with ``Scenario.from_dict``. The repository includes archetypes in ``examples/configs``. The campus archetype describes 3 microgrids with a spoofed-command attack and quantum-signed commands. Run this script from the repository root so the relative path resolves.

.. literalinclude:: snippets/ch03_step5.py
   :language: python

Output:

.. literalinclude:: snippets/ch03_step5.out
   :language: text

The file holds a name, seed, horizon, microgrid count and a ``params`` block that switches on the attack and the defense. Loading it gives the same kind of ``Scenario`` you built by hand, so you can change it with ``with_...`` methods before running.

Step 6: The pandapower solver (optional)
----------------------------------------

The ``solver`` backend runs an AC power flow with pandapower. The next script is skipped automatically when pandapower is not installed. It runs the same scenario on both backends.

.. literalinclude:: snippets/ch03_step6.py
   :language: python

Output:

.. literalinclude:: snippets/ch03_step6.out
   :language: text

The solver run reports ``pandapower`` as the backend that actually ran. Served and unserved energy agree with the analytic run, and the solver adds bus voltages. The analytic backend does not compute them, so its voltage entry is ``None``. The minimum bus voltage is 1.016 per unit.

Answers
-------

**Answer 1.** Served power stops growing once it reaches its 612 kW limit. The sweep shows 335.6 kW served at a demand of 336 kW, and 612.0 kW served at 636 kW, so the limit is reached somewhere between those two demands. Critical EENS becomes nonzero well after that, between base loads of 650 and 700 kW (total demand about 1990 to 2140 kW): at 650 kW the critical EENS is still 0.0000, and at 700 kW it is 0.0301 kWh. The dispatch sheds non-critical load first, so the critical load is only hurt once it alone exceeds the supply.

Where next
----------

Continue with :doc:`ch04_comms`. The :doc:`power layer reference <power>` and the :doc:`../api/power` page cover the models and options in more detail.
