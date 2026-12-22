CLI reference
=============

The installed console entry point is ``quam``. From the source directory,
``python3.11 -m quam.cli`` calls the same parser and handlers. All subcommands are listed below.

Catalog and environment
-----------------------

``info``
   Print version, interpreter, optional-dependency availability, and backend
   availability. Dependency detection is not a completed simulation.
``list WHAT [--json]``
   Targets: ``attacks``, ``defenses``, ``protocols``, ``feeders``,
   and ``slots``. Slots enumerate extension anchors. The slots and feeders
   handlers support the JSON flag where applicable.
``describe NAME [--json]``
   Print attack or defense summary, options, defaults, requirements, and citation.

Run and analyze
---------------

``run [SCENARIO] [--set KEY=VALUE] [--json [PATH]] [--describe] [--no-validate]``
   Execute one scenario. ``--json`` without a path prints the full summary;
   a path writes it. ``--describe`` prints the scenario before execution.
   ``--no-validate`` bypasses the facade's blocking preflight.
``batch [SCENARIO] [--set KEY=VALUE] [--seeds SEEDS]``
   Run a seed set and print metric means and confidence intervals. The default
   seeds are ``1-8``; comma-separated lists are also accepted.
``sweep [SCENARIO] [--set KEY=VALUE] --param PARAM --values VALUES [--seeds SEEDS]``
   Evaluate comma-separated parameter values over seeds, defaulting to ``1-4``.
   Values are parsed as JSON where possible, otherwise as strings.

For these three commands, the optional input is scenario YAML, scenario JSON,
or ``-`` for JSON from standard input. Omission selects a baseline.
These inputs are not deployment YAML. Repeated ``--set`` flags override top-level
scenario fields or parameter keys. A dotted path nests within ``params``;
``--set industroyer.mode=iec104`` therefore changes that nested block.

Checks and measurement
----------------------

``regression``
   Execute the integrated regression gate and return its exit status.
``verify [--quick]``
   Execute correctness checks and write tables and available figures. Quick
   mode shortens workloads; inspect individual verdicts, not only the exit code.
``bench [--quick]``
   Measure runtime, provider step shares, scaling, and step-size sensitivity.
``reproduce``
   Invoke the predefined multi-seed analysis reproduction runner. It has no
   command-specific options.

Additional entry points
-----------------------

``figures [--out PATH] [--only KEYS] [--quick] [--no-figures]``
   Artifact-generation entry point. Default output is ``artifacts``. Its
   experiment content is outside this simulator guide.

Every subcommand accepts ``--help``. The top-level parser also accepts
``--version``. This covers the command names in ``quam.cli.build_parser``.

Executed examples
-----------------

Example commands from the repository root:

.. code-block:: console

   /usr/local/bin/python3.11 -m quam.cli list protocols --json
   /usr/local/bin/python3.11 -m quam.cli describe qds --json
   /usr/local/bin/python3.11 -m quam.cli run --set horizon_s=3 --json
   /usr/local/bin/python3.11 -m quam.cli batch --set horizon_s=3 --seeds 1-3
   /usr/local/bin/python3.11 -m quam.cli sweep --set horizon_s=3 --param quantum_base_qber --values 0.01,0.03 --seeds 1-2

