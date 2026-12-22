Analysis and verification
=========================

``quam.analysis`` repeats scenarios over seeds and aggregates numeric metrics.
``Scenario.batch`` delegates to the batch runner, returning per-metric means
and Student-t confidence intervals. ``Scenario.sweep`` evaluates selected
parameter values across seeds. Keep the physical settings and seed set fixed
when comparing alternatives unless the changed setting is the experimental
variable.

A confidence interval describes the sampled stochastic variation under the
model. It does not account for unmodeled physics or uncertain calibration.
Check whether the selected metric exists and whether values are finite before
interpreting a summary. Small tutorial samples demonstrate the API, not
statistical sufficiency.

Verification provides complementary checks of correctness against analytic or
reference baselines. See the validation chapter for module coverage and the
meaning of unverified reference results. The snippet below runs three short
analytic scenarios and checks that the energy-not-served mean lies within its
reported interval. It prints the mean and lower and upper limits in kWh.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/analysis.txt
   :language: python
