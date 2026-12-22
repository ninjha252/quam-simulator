Quantum mathematical primitives
===============================

These modules expose mathematical models used by quantum protocol mechanisms. They do not establish security of a physical implementation.

quam.quantum.primitives.qds_math
--------------------------------

.. automodule:: quam.quantum.primitives.qds_math
   :members: qds_key_bits_required, irreducible_polynomial, toeplitz_hash, QDSKeyShare, QDSSignature, qds_sign, qds_verify, combine_shares, derive_key_shares
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qss_math
--------------------------------

.. automodule:: quam.quantum.primitives.qss_math
   :members: shamir_split, shamir_reconstruct
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qcka_math
---------------------------------

.. automodule:: quam.quantum.primitives.qcka_math
   :members: binary_entropy, conference_key_rate, ghz_fidelity_to_errors
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qcka_n_math
-----------------------------------

.. automodule:: quam.quantum.primitives.qcka_n_math
   :members: conf_multicast_key_bits, conference_key_rate_n, serialize_command, conf_xor, group_mac_tag, group_mac_verify
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qba_math
--------------------------------

.. automodule:: quam.quantum.primitives.qba_math
   :members: fault_tolerance_ok, detectable_agree
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qma_math
--------------------------------

.. automodule:: quam.quantum.primitives.qma_math
   :members: qma_key_bits_required, serialize_measurement, const_time_eq, wc_mac_tag, wc_mac_verify, default_poly
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qstt_math
---------------------------------

.. automodule:: quam.quantum.primitives.qstt_math
   :members: breakeven_dt_s, clock_offset_from_asymmetry, spoof_detected
   :undoc-members:
   :imported-members:

quam.quantum.primitives.qcsn_math
---------------------------------

.. automodule:: quam.quantum.primitives.qcsn_math
   :members: breakeven_dt_s, spoof_detected, dphi_from_dt, aggregate_bias, residual_after_coverage
   :undoc-members:
   :imported-members:

quam.quantum.primitives.kak_math
--------------------------------

.. automodule:: quam.quantum.primitives.kak_math
   :members: compute_effective_qber, is_channel_compatible, compute_transmission_cost, estimate_fallback_key_bits
   :undoc-members:
   :imported-members:

