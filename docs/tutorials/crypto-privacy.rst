Crypto and privacy
==================

``quam.crypto`` models classical cryptographic costs and confidentiality
bookkeeping. The PQC authorizer charges ML-KEM and ML-DSA cost assumptions.
Command authentication uses ML-DSA-65 when the optional crypto dependency is
installed. Results identify a keyed stand-in if that dependency is unavailable.
Harvest-now-decrypt-later outcomes depend on the configured adversary and
future compromise assumptions. They are scenario outputs, not forecasts of
when cryptosystems will fail.

``quam.privacy`` models an observer's access to message metadata and inference
from those observations. Global, node-tap, and edge-tap scopes describe which
traffic is visible. Cover traffic and observation loss affect what the inference
model sees. Ground truth about the sender's intention should not be substituted
for the observation contract when extending an attacker.

The example imports the PQC authorizer and exercises privacy visibility for
one tapped edge. One observation is on that edge and one is outside it. This
checks the observer boundary without making a cryptographic claim or fitting
an inference model. Privacy experiments should state the scope, traffic mix,
seeds, and evaluation metric explicitly.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/crypto-privacy.txt
   :language: python
