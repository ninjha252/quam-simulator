Tutorials
=========

Step-by-step tutorial
---------------------

Eight short chapters take you from a first run to your own extensions. Each
step shows a small script, the exact output it printed, and what the output
means. Every number comes from a real run, and the scripts live in
``docs/tutorials/snippets`` so you can run them yourself from the repository root
(with ``PYTHONPATH=.`` unless QuAM is pip-installed).
Chapters 1 to 4 need nothing beyond the standard install. Later chapters mark
the steps that need an optional package.

.. toctree::
   :maxdepth: 1

   ch01_quam_in_5_minutes
   ch02_cosimulation_loop
   ch03_power
   ch04_comms
   ch05_quantum
   ch06_attacks
   ch07_defenses
   ch08_extending

Layer reference tutorials
-------------------------

Read the kernel chapter first, then choose the layers relevant to your study.
Each final code block is an independently executed Python example. Start Python
in the repository root and paste the block, or execute the corresponding file from
``docs/examples`` using Python's ``-c`` option. The examples use local analytic
paths and do not require downloads.

.. toctree::
   :maxdepth: 1

   core
   quantum
   protocols
   comms
   power
   threats
   defenses
   crypto-privacy
   deployment
   analysis
