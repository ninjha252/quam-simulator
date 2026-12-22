Quickstart
==========

Start in the the repository root directory with the interpreter that has your intended
dependencies. Run the following code in a Python session, or pass its text to
Python's ``-c`` option. No files or network connections are needed by this
example.


Run from the repository root with Python 3.11.

.. literalinclude:: examples/quickstart.txt
   :language: python

The executed example printed ``first-run 0.732704 0.000629``. The second and
third values are served energy and energy not served, in kWh, over five
simulated seconds. They are a smoke example, not a calibrated site estimate.

The builder methods return a new scenario. Keep the return value when changing
backends or adding components. To inspect model requirements before execution,
call ``scenario.validate()``; ``scenario.check()`` raises on blocking issues.
``scenario.run()`` performs this check by default.

For an experiment, save the scenario's ``to_dict()`` output together with the
result's ``to_dict()``, the source revision, seed, and actual backends. Repeat
across seeds for statistical comparisons. See :doc:`scenarios` and
:doc:`tutorials/analysis`.
