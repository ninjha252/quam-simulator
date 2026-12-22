Use case: hybrid HTTP and NER packet
====================================

``quam.hybrid`` studies selective protection of XML leaves carried in a logical
HTTP transaction. Classification assigns sensitivity levels to leaf content;
a policy requests protection modes; the packet layer encodes and verifies the
result. Byte transport, key availability, and modeled protection costs are
separate concerns.

Detection and protection
------------------------

``SchemaBaseline`` uses schema-related rules. ``RegexBaseline`` provides a text
baseline. ``HybridDetector`` combines schema and entity detections; its default
NER path needs an installed spaCy model. Learned spaCy and BERT wrappers need
local model artifacts and their dependencies. No trained model or quality claim
is implied by importing the packet library.

Protection modes in ``quam.hybrid.types.Mode`` are:

* ``M0``: plaintext.
* ``M1``: X25519 with AES-256-GCM.
* ``M2``: X25519 with modeled ML-KEM-768 and AES-256-GCM.
* ``M3``: QKD-keyed AES-256-GCM.
* ``M4``: QKD one-time pad with a Wegman-Carter tag.
* ``M5``: QSDC using an asymptotic calibrated model.

These names describe the model's mode paths; they do not imply that every
component is an implemented production cryptosystem. In particular, the KEM
part of M2 is modeled and M5 is a channel model. Sensitivity requirements and
available link resources constrain requested modes, so inspect effective modes
and accounting rather than recording only a policy request.

The packet API
--------------

``encode`` accepts XML, path-to-mode labels, HTTP metadata, a sealer, an
integrity key, and a seed. Leaf paths use local XML names with one-based sibling
indices. ``decode`` checks the logical transaction and uses a ``ReplayGuard``
to track accepted counters by host and transaction source. Quantum frames and
payloads are separate inputs for the paths that need them.

The executed example below performs a local byte-level round trip. It uses
``TestSealer``, a test-only sealer, so the ``M1`` label here does not demonstrate
an X25519 exchange or production encryption. It also calls the schema baseline,
not a trained NER model. No HTTP server or network socket is opened. The decoded
XML must equal the original string. Use ``ModeSealer`` and the link/resource
model when investigating modeled mode costs and key consumption.


.. literalinclude:: examples/hybrid.txt
   :language: python
