Attacks
=======

QuAM can arm several attack mechanisms against the same grid and compare each one with a run that has no attack. This chapter covers four mechanisms that are modelled on public incident reports: Industroyer2, FrostyGoop, a Stuxnet-style replay of sensor data, and the 2015 Ukraine campaign. They are models of how each mechanism acts on a microgrid. They are inspired by the public reports, and they are not reproductions of the original malware or of the real events.

.. figure:: ../_static/tutorials/ch06_ukraine_timeline.png
   :alt: Extra load shed over time for the hijack-only run and the all-stage Ukraine 2015 run
   :width: 80%

   Extra load shed over time, compared with a foothold-only run, for a hijack-only campaign and for all six stages (Steps 5 and 6). Red triangles mark manual breaker closures. Generated from real runs with ``python docs/tutorials/snippets/make_figures.py ch06_ukraine_timeline`` (from the repository root).

In this chapter you will:

* Read what an attack does and which options it takes with ``describe_attack``.
* Run Industroyer2 against an islanded system and count the breaker commands.
* Compare FrostyGoop with and without Modbus authentication.
* Show that a Stuxnet-style replay hides a real frequency excursion from the operator.
* Build the Ukraine 2015 campaign one stage at a time and read its event timeline.

These four attacks are opt-in. Each module hands you a provider through ``extension()``, and you attach it with ``with_provider(provider, after=anchor)``. If you arm the attack without attaching the provider, nothing happens. The snippets do both steps. Each attack leaves a ledger of what it did, which you read with ``result.stats(name)``, for example ``result.stats("industroyer2")``. The same ledger is also in ``result.threat_stats[name]``.

Step 1: Read the description
----------------------------

``quam.describe_attack(name)`` returns a summary, the option names with their defaults, and a citation. Reading it first tells you what an attack needs before you run it.

.. literalinclude:: snippets/ch06_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch06_step1.out
   :language: text

The summary says Industroyer2 uses only IEC-104 and sends direct-execute breaker-open commands. For ``start_s`` and ``end_s``, ``default=None`` means the attack falls back to the attack window of the scenario. ``gen_loss_frac`` sets how much generation the attack takes out.

Step 2: Industroyer2
--------------------

The attack sends IEC-104 breaker-open commands to the grid. Here the system is 3 microgrids on the queueing comms model, and the first microgrid is islanded at 5 s. The island is needed: an island has to hold frequency with its own generation, so losing generation hurts. Without it, the attack had no visible effect in the runs we tried. The attack runs from 10 s to 50 s with ``gen_loss_frac=0.6``.

**Quiz 1:** the run is 60 s long and the grid is small. Will the attacked run lose a few percent more energy than the clean run, or orders of magnitude more? Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch06_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch06_step2.out
   :language: text

Five commands go out and all five are accepted, because nothing in this scenario checks them. Five breakers are open at the peak, 324 kW of generation is lost, and the frequency collapses. Chapter 7 returns to this attack and shows why the command-signing defenses do not stop it.

Step 3: FrostyGoop
------------------

FrostyGoop writes Modbus registers on controllers. The model maps a write to a cut in the load that a controller serves. That mapping is a modelling choice made for this simulator, not something taken from the incident report. The script runs the attack twice, once against an open Modbus link and once with ``secure_modbus=True``, which makes the controller reject unauthenticated writes. The attack runs from 10 s to 40 s, and ``restore_s=20`` is the time an operator needs to restore the controller after a cut.

.. literalinclude:: snippets/ch06_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch06_step3.out
   :language: text

On the open link the single write succeeds and cuts 66 kW at the peak, so EENS rises from 0.006 to 0.372 kWh. With secure Modbus the write is rejected and the result is identical to the run with no attack.

Step 4: A Stuxnet-style replay
------------------------------

A replay attack does not damage the grid directly. It makes the operator's display show old, healthy readings while the real frequency drifts. In ``governor`` mode, the attacker also changes the governor setting, so the true frequency moves away from nominal. The system is islanded at 1 s so that the governors have to hold the frequency. The attack runs from 60 s to 115 s. The alarm band comes from ``describe_attack`` rather than being typed into the script.

.. literalinclude:: snippets/ch06_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch06_step4.out
   :language: text

The physical frequency leaves the 0.40 Hz alarm band for 7 ticks and reaches a deviation of 0.467 Hz, with the first true alarm at 80 s. The operator's view tops out at 0.205 Hz, so it never alarms: 0 alarm ticks. This is the point of the attack. The grid is in trouble and the display says it is not.

Step 5: The Ukraine 2015 campaign
---------------------------------

The campaign is a sequence of stages: ``foothold``, ``hmi_hijack``, ``comms_denial``, ``converter_brick``, ``wiper`` and ``ups``. You can pass any subset of stages. The script adds them cumulatively and prints the extra EENS over a foothold-only run, plus the time of the last manual or remote restoration. The module defaults are hour-scale, which makes slow runs, so the script compresses the timings: a 2700 s horizon with ``manual_restore_s=1200.0``. Treat the absolute times as compressed, and compare the rows with each other.

**Quiz 2:** which stage adds the most unserved energy, and which one leaves a substation dark the longest? The rows are cumulative, so a stage's contribution depends on the stages added before it. Answer 2 is at the end of the page.

.. literalinclude:: snippets/ch06_step5.py
   :language: python

Output:

.. literalinclude:: snippets/ch06_step5.out
   :language: text

The ``comms_denial`` row adds a negative amount: its total is lower than the ``hmi_hijack`` row even though its last restoration comes much later. The stages interact, so the totals do not simply add. Here the flood delays the operator's restore messages to 1443 s, but a delivered restore does not itself end an outage in the model: load returns when the attacker's open command stops being refreshed. The flood also drops some of those refresh commands, so two of the three outages end earlier, and a late refresh reopens one of them for about 100 s. The table should not be read as a ranking of the stages in isolation.

Step 6: The event timeline
--------------------------

With all six stages armed, ``result.stats("ukraine2015")["events"]`` lists what happened and when. The figure at the top of the page plots the load shed over time from runs like these.

.. literalinclude:: snippets/ch06_step6.py
   :language: python

Output:

.. literalinclude:: snippets/ch06_step6.out
   :language: text

The attacker opens breakers at three microgrids, 30 s apart, and each open command is accepted by the gate and sheds load. Two converters, mg1 and mg2, are bricked, so they need a manual restoration (1413 s and 1443 s). The third, mg3, could be restored remotely, and that restore is delivered at 2042 s, which matches the last restoration time of the full campaign in Step 5. The remote restore has to wait until ``wiper_delay_s`` has passed after the wiper runs (2040 s here), so this late restoration only appears in runs that include the ``wiper`` stage. The fourth microgrid is never targeted.

Answers
-------

**Answer 1.** Orders of magnitude more. EENS goes from 0.0057 kWh to 5.3679 kWh, a factor of nearly a thousand, and the frequency collapses.

**Answer 2.** ``converter_brick`` adds the most, 83.25 kWh. ``wiper+ups`` leaves a substation dark the longest, with the last restoration at 2042 s. The ordering is cumulative: a different order of stages would split the totals differently.

Where next
----------

Continue with :doc:`ch07_defenses`. The :doc:`../api/threats` page lists the attack modules and their options.
