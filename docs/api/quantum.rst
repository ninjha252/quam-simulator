Quantum links
=============

Select analytic or SeQUeNCe-backed providers through the scenario facade. The SeQUeNCe provider needs its separate Python 3.12 environment. See :doc:`../tutorials/quantum`.

quam.quantum.provider
---------------------

.. automodule:: quam.quantum.provider
   :members: AnalyticQuantumLinkProvider
   :undoc-members:
   :imported-members:

quam.quantum.sequence_provider
------------------------------

.. automodule:: quam.quantum.sequence_provider
   :members: SequenceQuantumLinkProvider
   :undoc-members:
   :imported-members:

quam.quantum.analytic
---------------------

.. automodule:: quam.quantum.analytic
   :members: clamp, h2, NoiseModel, resolve_noise_model, fidelity_to_qber, qber_to_fidelity, fidelity_from_qber, FiniteKeyParameters, get_finite_key_params, secret_fraction_bb84, QKDLinkParameters, QuantumLinkHealth, QKDKeyPool
   :undoc-members:
   :imported-members:

quam.quantum.qkd_protocols
--------------------------

.. automodule:: quam.quantum.qkd_protocols
   :members: QKDProtocol, ProtocolSpec, resolve_protocol, protocol_key, protocol_spec, protocol_abort_qber, protocol_secret_fraction, chsh_witness, protocol_table, register_protocol, unregister_protocol, custom_protocols
   :undoc-members:
   :imported-members:

quam.quantum.finite_key
-----------------------

.. automodule:: quam.quantum.finite_key
   :members: binary_entropy, sample_indices, observed_error_rate, qber_upper_bound, finite_key_length, finite_key_estimate, FiniteKeyResult
   :undoc-members:
   :imported-members:

