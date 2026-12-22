Core kernel and orchestrator
============================

The kernel in ``quam.core`` advances a fixed-step simulation. A
``ScenarioConfig`` supplies the horizon and step size; ``n_steps`` is
``int(round(horizon_s / step_s))``. The orchestrator starts at zero and calls
each provider at ``i * step_s``. A horizon endpoint is not an extra step.
Use positive steps and choose a horizon consistent with the intended sample count.

Each provider receives its own seeded random generator during setup. At a
barrier, providers mutate the shared ``WorldState`` in order, then an optional
``on_step`` callback observes the result. All providers are torn down after the
loop. An extension should publish only its documented fields and avoid
silently overwriting another provider's inputs.

The following minimal provider records the clock. It demonstrates lifecycle and
barrier timing without introducing any physical model. For a full system run,
use ``Scenario.run()`` so the runner constructs the coupled provider chain.
The expected recorded times are ``[0, 1, 2]``.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/core.txt
   :language: python
