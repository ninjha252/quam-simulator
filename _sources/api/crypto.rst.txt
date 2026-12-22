Cryptographic cost models
=========================

PQC and TLS models provide cost and confidentiality accounting. These interfaces do not implement production lattice cryptography.

quam.crypto.pqc
---------------

.. automodule:: quam.crypto.pqc
   :members: PQCAuthorizer, chain_links
   :undoc-members:
   :imported-members:

quam.crypto.pqc_math
--------------------

.. automodule:: quam.crypto.pqc_math
   :members: kem_op_latency_s, sig_op_latency_s, kem_handshake_latency_s, kem_handshake_wire_bytes, kem_harvestable_ciphertext_bytes, sig_message_overhead_bytes, sig_public_key_bytes, shared_secret_bits, pqc_established_bps, kex_family, kex_harvestable_bytes, kex_wire_bytes, kex_secret_bits, kex_handshake_latency_s, confidentiality_is_computational, broken_by_crqc, broken_by_pqc_cryptanalysis, recoverable_bits, crqc_recoverable_bits, otp_keystream, otp_encrypt, otp_decrypt, kem_ciphertext_seal, recover_secret_after_break, modeled_kem_encapsulate, sizes_consistent_with_kyber_dilithium
   :undoc-members:
   :imported-members:

quam.crypto.tls_math
--------------------

.. automodule:: quam.crypto.tls_math
   :members: record_overhead_bytes, records_for_payload, wrap_overhead_bytes, handshake_rtts, handshake_latency_s, session_overhead_ratio, confidentiality_is_computational, harvestable_bytes
   :undoc-members:
   :imported-members:

