Deployment specifications
=========================

A ``DeploymentSpec`` describes a site as microgrids, a feeder, DER units,
loads, communication architecture, and optional threat and defense settings.
``from_dict`` and ``from_yaml`` load the structure; ``validate_or_raise`` checks
it. ``run_deployment`` accepts a spec, a dictionary, or a YAML path and returns
an aggregate summary dictionary.

Compilation puts the electrical feeder and portfolios in a structured
``params["deployment"]`` block and uses ``comms.size_tier`` as the communication
sizing field. Do not confuse that size tier with a literal electrical feeder.
Microgrid names must form the set ``mg0`` through ``mgN-1``. DER roles and
positive capacities are validated, with battery energy capacity supplied
separately from its power rating.

The example uses the scale helper to construct two microgrids, validates the
result, and runs an analytic three-second experiment. It demonstrates the full
spec-to-run path without requiring YAML or an AC solver. The configuration
reference lists all schema fields and the bundled YAML examples provide more
site-oriented starting points.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/deployment.txt
   :language: python
