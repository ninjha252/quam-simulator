Quantum layer
=============

The quantum layer supplies the secret key that the defenses draw on. By default it uses a fast analytic model of a QKD link: given a fibre length, a protocol and a set of hardware parameters, it returns a quantum bit error rate (QBER) and a key rate at every tick. In this chapter you will change those inputs one at a time and watch the key supply respond.

.. figure:: ../_static/tutorials/ch05_key_rate_distance.png
   :alt: Key rate against fibre length for the ideal and realistic hardware presets, on a log scale
   :width: 80%

   Mean key rate against fibre length for the two hardware presets (BB84, analytic backend, seed 7). Generated from a real run with ``python docs/tutorials/snippets/make_figures.py ch05_key_rate_distance`` (from the repository root).

In this chapter you will:

* Read the QBER, key rate and backend of a default run.
* Switch between the ``ideal`` and ``realistic`` QKD hardware presets, and see what the realistic one models.
* Set the preset through the ``QUAM_QKD_HARDWARE`` environment variable, and see which setting wins when both are given.
* Sweep fibre length and compare how the two presets lose key rate.
* Compare the built-in QKD protocols.

Step 1: A default run
---------------------

A scenario that sets nothing about the quantum layer still has one. The analytic backend runs, and since the realistic hardware preset is the default, the numbers already include detector imperfections. The result reports the backend that actually ran, which matters later when an optional backend can fall back.

.. literalinclude:: snippets/ch05_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch05_step1.out
   :language: text

The mean QBER is 3.4 percent and the link delivers about 663 secret bits per second. Both are averages over this short run. ``quantum_backend`` is ``analytic``, as expected.

Step 2: Ideal against realistic hardware
----------------------------------------

The ``quantum_hardware`` parameter selects a preset. The ``ideal`` preset has no detector imperfections. The ``realistic`` preset adds the imperfections of a real QKD receiver: a detector with limited efficiency, dark counts (clicks with no photon), a detector error that adds to the QBER, and a fibre loss figure. Its values come from the published GYS row of Ma, Qi, Zhao and Lo, Phys. Rev. A 72, 012326 (2005). The script prints the preset fields straight from ``HARDWARE_PRESETS``.

.. literalinclude:: snippets/ch05_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch05_step2.out
   :language: text

The realistic preset raises the QBER from 1.1 to 3.4 percent and cuts the key rate from about 1025 to 663 bit/s. The detector error of 0.033 adds to the QBER, and the low detector efficiency and the dark counts cut the number of usable detections. The first row of this output is the same as in Step 1, which confirms that realistic is the default.

Step 3: The environment variable
--------------------------------

The preset can also be chosen without touching the scenario, through ``QUAM_QKD_HARDWARE``. That is useful when you want to rerun a whole script or test suite under another preset. The resolution order is: the explicit ``quantum_hardware`` parameter, then the variable, then ``realistic``. The script sets the variable with ``os.environ`` before it runs anything.

.. literalinclude:: snippets/ch05_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch05_step3.out
   :language: text

With the variable set to ``ideal`` and no parameter, the run matches the ideal row of Step 2. When the scenario also passes ``quantum_hardware="realistic"``, the result matches the realistic row, so the explicit parameter wins.

Step 4: A distance sweep
------------------------

Fibre loss grows with length, so the key rate falls. ``with_quantum(distance_km=...)`` sets the link length. The script runs each preset at five lengths and prints each rate as a fraction of the rate at 5 km, so the two curves can be compared on the same footing.

**Quiz 1:** at 100 km, which preset keeps the smaller fraction of its 5 km key rate? Which one loses more bits per second in absolute terms? Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch05_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch05_step4.out
   :language: text

Both presets fall by roughly a factor of ten between 50 and 100 km, and the ideal preset is not flat either, because fibre loss applies to both. The figure at the top of the page shows the same sweep at 5 km steps on a log scale, where the two lines run nearly parallel.

Step 5: Comparing protocols
---------------------------

``quam.list_qkd_protocols()`` returns the registered protocols with their abort threshold (the QBER above which no key is produced) and their sifting efficiency (the fraction of raw detections that survive basis matching). The script runs three of them on the same realistic link. E91, SARG04 and COW are also registered.

.. literalinclude:: snippets/ch05_step5.py
   :language: python

Output:

.. literalinclude:: snippets/ch05_step5.out
   :language: text

BB84 gives the highest rate, six-state follows, and B92 is lowest. The order follows the sifting efficiency, but the rates are not proportional to it. B92 also has the tightest threshold, 6.5 percent, so it is the first to stop producing key as QBER rises.

Step 6 (optional): The SeQUeNCe backend
---------------------------------------

The analytic model can be replaced by a live BB84 simulation in SeQUeNCe. This needs the separate SeQUeNCe worker environment, which a default install does not have, so the automatic checks skip this step when the worker is missing. If the worker cannot start, the run falls back to the analytic model. That is why the script prints ``quantum_backend``: it tells you which model produced the numbers, not which one you asked for.

.. literalinclude:: snippets/ch05_step6.py
   :language: python

Answers
-------

**Answer 1.** The realistic preset keeps the smaller fraction: 1.0 percent of its 5 km rate at 100 km, against 1.3 percent for the ideal preset. The ideal preset loses more bits per second in absolute terms, because it starts higher: from 1290.0 to 16.2 bit/s, a drop of about 1274, compared with about 836 for the realistic preset (844.7 to 8.2). Which one "loses more" depends on whether you count bits or fractions.

Where next
----------

Continue with :doc:`ch06_attacks`. The :doc:`../api/quantum` page covers the backends and the protocol registry.
