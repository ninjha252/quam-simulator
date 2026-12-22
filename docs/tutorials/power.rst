Power and control
=================

``quam.power`` provides analytic dispatch and an optional pandapower AC
solver. The analytic path is useful for energy and control experiments.
The solver path adds electrical bus and line quantities and supports
estimator-dependent threats. Its dependencies and convergence behavior must
be checked before claiming an AC result.

The control path distinguishes delivered secondary setpoints from primary
fallback. Accepted control intent can affect load shedding. With dynamics
enabled, a frequency model adds swing response, rate of change of frequency,
under-frequency load shedding, and collapse behavior. This is a reduced
transient model, not an electromagnetic transient solver.

``served_kwh`` and ``eens_kwh`` summarize energy over the run. Frequency
accessors have special missing or collapse semantics: ``freq_nadir_hz`` returns
``None`` if the result reports collapse. Preserve that distinction in analysis.
The example enables dynamics on a short analytic baseline and checks only
nonnegative served energy. It does not claim to validate the transient solver
or trigger a protective trip.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/power.txt
   :language: python
