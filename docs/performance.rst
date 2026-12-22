Performance and scaling
=======================

``quam bench`` measures the implementation on the machine running it. It
records machine and interpreter information, total runtime, wall seconds per
simulated second, provider step-call counts, communication work counts, and
provider time shares. The provider share is based on measured step calls;
it is not an allocation of all setup and teardown costs.

The reference configuration uses three microgrids and analytic quantum and
power. Three reference runs produce a median. The scaling series uses campus
configurations with 1, 2, 4, 8, and 16 microgrids and analytic power, isolating
in-process scaling from AC solver setup. Full mode uses longer horizons and
more scaling repetitions than quick mode.

A step-size series uses 1, 0.5, and 0.25 second synchronization intervals with
an attack enabled. Short analytic and SeQUeNCe quantum runs are compared when
the worker environment is available. A worker fallback is reported distinctly
from successful SeQUeNCe timing. Neither a short benchmark nor the analytic
scaling series establishes a real-time guarantee for a solver-backed site.

Rerun the harness
-----------------

These commands are **environment-dependent** because they
write benchmark artifacts and can start optional worker processes. Use a
writable experiment checkout. The Python interface
``quam.verify.bench.run(quick=False, out=...)`` can select the output directory.

.. code-block:: console

   python3.11 -m quam.cli bench --quick
   python3.11 -m quam.cli bench

Scale analysis
--------------

``quam.analysis.scale.make_large_deployment`` generates a shallow feeder with
PCC, hub, and one bus per microgrid, plus solar, battery, and diesel portfolios.
It returns a deployment dictionary; it does not measure runtime itself. A
scale experiment should state the number of microgrids and buses, horizon,
time step, coordination, backend, repetition count, and solver convergence.
Shallow generated topology does not establish performance on arbitrary deep
or poorly conditioned feeders.

The executed snippet below times tiny analytic deployments. Its elapsed times
are local observations and will vary. The first call includes import or setup
costs that later calls may avoid; use repetitions and an explicit warmup policy
for publishable timing. Selecting ``power_backend="solver"`` changes the
experiment and requires its dependencies and convergence checks.


.. literalinclude:: examples/scale.txt
   :language: python
