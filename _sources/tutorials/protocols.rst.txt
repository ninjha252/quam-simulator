Protocol primitives
===================

``quam.proto`` defines message classes and a protocol interface with
``on_tick`` and ``on_message`` hooks. Message envelopes carry latency budgets,
priority, authentication requirements, and size. These are model configuration
values. For example, the GOOSE class sets a 3 ms latency budget.

``quam.proto.quantum`` contains quantum protection mechanisms used by the
providers and defense gates. A primitive's authentication result is distinct
from successful network delivery and from permission to actuate a device.
The QDS signing path binds command content to a canonical byte representation.
Changing an actionable field must change the bytes being authenticated.

The example checks the GOOSE budget and demonstrates that changing a shed
fraction changes the QDS command representation. This is a content-binding
smoke check; it does not exercise signing, key distribution, or a forgery trial.
The integrated defense examples and verification checks cover those separate
questions. ``available_protocols()`` shows the protocol registry entries loaded
in the current process.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/protocols.txt
   :language: python
