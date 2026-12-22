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

Comparison with published results and reference simulators
----------------------------------------------------------

**Quantum links.** With the detector and fiber parameters published by Ma et
al. (PRA 72, 012326, 2005), the decoy-state model stops producing key at
142.19 km, against the 142.05 km reported in that paper for the asymptotic
decoy-state protocol. Measured data from Peng et al. (PRL 98, 010505, 2007)
are used only where the paper reports every input: from the measured signal
gain and background, the model predicts the gain of the weaker decoy pulses
within 0.1 % and 1 %. The no-decoy distance (40 km against a published "about
30 km") is an open discrepancy and is marked as an expected failure in the
tests.

.. figure:: _static/validation/fig_qkd_hardware.png
   :alt: Secret key rate against fiber length on a log scale for ideal and realistic detectors. The realistic curve lies below the ideal one and drops to zero near 173 km; the ideal curve has no cutoff within the plotted range.
   :width: 80%

   Secret key rate of a BB84 link against fiber length. Realistic detectors
   (dark counts and a 3.3 % intrinsic error) lower the rate and give the link a
   finite reach of about 173 km.

**Power.** A 30 MW load step was applied to the IEEE 14-bus case in the
power-system simulator ANDES and in QuAM, with QuAM's inertia, droop and
governor time constants taken from the ANDES case rather than fitted. QuAM has
two governor models. The default uses a single time constant; the optional
detailed governor (``governor_model="tgov1"``) adds a valve lag and a turbine
lead-lag of the same type as the ANDES case. With the detailed governor the
lowest frequency is within 0.007 Hz of ANDES and is reached at the same time.
The default governor settles at the same frequency, but it dips 0.055 Hz lower
and overshoots before settling, because it has no part of the governor response
that acts almost at once.

.. figure:: _static/validation/fig_power.png
   :alt: Grid frequency after a 30 MW load step at one second. ANDES and QuAM with the detailed governor dip to about 59.74 Hz and settle near 59.82 Hz along nearly the same curve; QuAM with the default governor dips to about 59.68 Hz, overshoots to about 59.87 Hz and then settles at the same frequency.
   :width: 80%

   Grid frequency after a 30 MW load step on the IEEE 14-bus case, simulated
   with ANDES and with the two governor models of QuAM.

**Communication.** The same control and flood traffic was replayed in the
packet-level simulator ns-3 on the controller-to-controller backbone. Without
an attack, the default delivery model agrees with ns-3 to within 0.2 ms, the
persistent queue to within about 3 ms, and the loss rates agree. When a
link fails, a third of the messages miss their deadline in both simulators. At
the flood strength used by the flood scenarios (about four times the link
capacity), both simulators show that control messages in the flooded direction
miss their deadline. For moderate floods the answer depends on how the flood
arrives within a time step, and QuAM's persistent queue matches ns-3 when the
flood arrives as a burst. QuAM books both directions of a link against one
capacity, so it congests the direction opposite to a flood more than ns-3
does.

.. figure:: _static/validation/fig_network.png
   :alt: Three bar charts comparing QuAM's two delivery models with four ns-3 replay variants for C37.118 messages in the flooded direction, showing mean delay, 95th percentile delay and deadline-miss rate for no attack and three flood strengths.
   :width: 100%

   C37.118 delivery in the flooded direction. ``quam_layered`` is the default
   delivery model and ``quam_persistent_queue`` the optional persistent queue.
   The ``ns3_*`` bars are ns-3 replays in which the flood arrives as a burst at
   the start of each step (``burst``) or spread over the step (``paced``), with
   a priority or a first-in first-out queue.

Rerunning the gate
------------------

These commands have not been run as part of building this documentation. Full regression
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
