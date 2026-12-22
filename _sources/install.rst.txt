Installation and environments
=============================

Install the analytic simulator from the repository root with:

.. code-block:: console

   python -m pip install -e .

The analytic path has no mandatory third-party runtime dependencies. Install
optional scientific features with:

.. code-block:: console

   python -m pip install -e '.[power,yaml,viz]'

The ``power`` extra provides NumPy and pandapower for AC flow and state
estimation. The ``yaml`` extra provides PyYAML, and ``viz`` provides plotting
and tabular packages. Check the actual backend recorded in each result.

The ``crypto`` extra provides the cryptography and SymPy packages used by the
classical-cryptography break demonstration and the hybrid packet modes; those
features are skipped when the packages are absent.
The ``verify`` extra provides SciPy and psutil for the reference verification
checks and the benchmark command. The ``ml`` extra provides scikit-learn,
spaCy, Transformers, PyTorch and Qiskit for the learned hybrid policy,
entity-recognition training and the Shor demonstration; it is a large download
and is not included in ``full``.

The optional SeQUeNCe-backed provider uses a separate Python 3.12 worker.
Its setup script is ``quam/quantum/sequence_worker/setup_env.sh``. Without a
provisioned worker, the quantum layer can fall back to the analytic model.

Build the guide with ``make docs`` after installing
``docs/requirements.txt``.
