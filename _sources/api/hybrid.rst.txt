Hybrid packet interfaces
========================

Packet encoding, decoding, detection, and protection modes support the hybrid HTTP and NER packet use case. See :doc:`../hybrid-packet` for model limitations.

quam.hybrid.packet
------------------

.. automodule:: quam.hybrid.packet
   :members: IntegrityError, ReplayError, Sealer, TestSealer, QuantumFrame, HybridPacket, DecodedPacket, ReplayGuard, encode, decode
   :undoc-members:
   :imported-members:

quam.hybrid.types
-----------------

.. automodule:: quam.hybrid.types
   :members: Level, Mode, local_name, iter_leaf_paths
   :undoc-members:
   :imported-members:

quam.hybrid.baselines
---------------------

.. automodule:: quam.hybrid.baselines
   :members: SchemaBaseline, RegexBaseline
   :undoc-members:
   :imported-members:

quam.hybrid.modes
-----------------

.. automodule:: quam.hybrid.modes
   :members: parameters, CostLedger, KeyStream, gf128_mul, wc_hash, xor, Segment, LinkState, ModeSealer, binomial_tail, sampling_threshold, QSDCChannel, resolve, exposure_weight, qkd_attack, clopper_pearson, m5_detection
   :undoc-members:
   :imported-members:

