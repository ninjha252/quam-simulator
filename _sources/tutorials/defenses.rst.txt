Defenses and admission
======================

``quam.defenses`` implements policy and authentication gates and collects
admission statistics. These decisions connect delivered commands to accepted
control intent. The catalog exposes defenses through ``with_defense`` and
describes their requirements and options. See
:doc:`../attacks-and-defenses` for the full list of built-in names.

An authentication mechanism can reject a forged command while the system still
loses availability through congestion or exhausted keys. Report delivery and
key supply alongside admission metrics. Also distinguish a forged message
being blocked from legitimate traffic being blocked; the result exposes
separate counters and false-allow, false-block, and true-allow rates.

The following example enables QDS and prints the available KPI names. It does
not inject attack traffic, so a zero count or an undefined rate is not evidence
of attack resistance. For a comparison, use a controlled attack fixture plus
legitimate traffic, then inspect denominators as well as rates. The
verification layer includes an operating-point comparison for that purpose.


Run from the repository root with Python 3.11.

.. literalinclude:: ../examples/defenses.txt
   :language: python
