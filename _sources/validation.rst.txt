Validation and correctness checks
=================================

Correctness has several meanings in a coupled simulator: a formula can match
an analytic identity, a solver can agree with a direct reference call, and an
integrated experiment can preserve a causal relationship. These checks do not
by themselves validate every model assumption against a physical installation.

Integrated regression gate
--------------------------

``quam regression`` calls ``quam.scenarios.regression``. The gate tests baseline
sanity and seeded repeatability, quantum-to-delivery-to-power coupling,
admission policies, delivered control intent, congestion and priority effects,
and secondary-control fallback. It also invokes subsystem checks for quantum
protocols, attacks, defenses, transient dynamics, deployment, crypto, and
additional integration behavior.

Power checks compare healthy and perturbed cases and, where available, exercise
solver-backed quantities. Communications checks compare offered load, delivery,
priority protection, and control miss rates. Threat and defense checks compare
armed and unarmed mechanisms and attack versus legitimate admission. These are
correctness tests against configured analytic or reference baselines. They are
not evidence that all historical attack parameters or field measurements have
been reproduced.

Some optional-dependency checks can be skipped while the gate still succeeds.
Read the printed detail and record the environment. Do not equate a successful
process exit with coverage of every optional backend. The standalone privacy
revalidation also uses seed averaging that differs from single-run integration
checks.

Verification by module
----------------------

``quam verify`` uses ``quam.verify.runner`` to produce per-check records with
expected values, measured values, tolerances, methods, and verdicts.

* **Kernel:** hashes complete summaries for same-seed repeatability and
  changed-seed differences; compares outer-step refinement and internal
  dynamics-step refinement, including collapse timing and clipping caveats.
* **Power:** compares swing response to a separate numerical integration;
  checks trip and load-shedding behavior; compares AC results with a direct
  pandapower reference solve. Published-table provenance can remain unverified
  even when direct numerical parity passes.
* **Communications:** tests the analytic queue formula against the
  ``1 / (mu - lambda)`` reference and separately tests an event queue. It records
  message-class budgets with their external-reference limitations.
* **Quantum:** compares analytic and available SeQUeNCe distance behavior,
  finite-key calculations and coverage, and the QSDC rate model against its
  calibration anchors. Matching an anchor is not independent validation.
* **Protocol primitives:** checks valid and forged QDS messages, downgrade
  attempts, and malformed inputs. Zero accepted forgeries in a finite trial
  count gives an empirical bound, not proof of a much smaller theoretical rate.
* **Crypto and hybrid:** checks modeled KEM behavior and latency assumptions;
  reads held-out NER evaluation artifacts against schema and regex baselines.
  Artifact reuse does not retrain or reevaluate the detector from scratch.
* **Defenses:** compares forged-command and legitimate-command admission at
  configured operating points.

Verdicts are ``PASS``, ``FAIL``, ``SKIPPED``, and ``reference UNVERIFIED``. The
CLI returns failure when at least one row is ``FAIL``. An unverified reference
is not converted to failure by that exit-code rule. Inspect the table before
claiming external agreement. Output paths are chosen by the runner; its Python
``run(quick=False, out=...)`` interface can select an output directory.

Rerunning the gate
------------------

These commands are **environment-dependent**. Full regression
can exercise optional backends and subsystem side effects; the verification
command writes report artifacts. Use a writable experiment checkout with the
required local dependencies and model artifacts.

.. code-block:: console

   python3.11 -m quam.cli regression
   python3.11 -m quam.cli verify --quick
   python3.11 -m quam.cli verify

Executed local check
--------------------

This lightweight example checks an entropy identity, a secret-fraction boundary,
and serialized same-seed results. Serialization makes non-finite placeholders
comparable; ordinary Python equality treats NaN as unequal to itself. It is
not a replacement for the full gate.


.. literalinclude:: examples/verification.txt
   :language: python
