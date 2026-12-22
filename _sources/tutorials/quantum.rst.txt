Quantum links
=============

``quam.quantum`` supplies the analytic link model and the optional SeQUeNCe
adapter. Link outputs include QBER, key rate in bit/s, and fidelity. Key pools
fill and drain as protocols demand secrets. A low QBER alone does not guarantee
sufficient key supply; inspect rate and consumption as well.

The analytic BB84 secret fraction uses binary entropy and a reconciliation
penalty. Other supported protocol curves are parameterized abstractions, not
independent security proofs. Built-in choices include BB84, six-state, B92,
E91, SARG04, and COW. The SeQUeNCe worker adds substrate execution capabilities,
but the selected protocol and configured link path determine what is executed.
Do not assume every analytic protocol runs a distinct physical worker model.

The SeQUeNCe-backed provider needs a separate Python 3.12 environment and can
fall back to analytic execution. Record ``result.quantum_backend``. The example
explicitly uses analytic BB84, checks that increasing error reduces its secret
fraction, and prints the observed mean QBER. Random link dynamics mean this
mean need not equal the configured base QBER exactly.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/quantum.txt
   :language: python
