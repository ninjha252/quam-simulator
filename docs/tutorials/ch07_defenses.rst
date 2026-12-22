Defenses on one attack
======================

This chapter takes a single attack and runs it against several defenses, one after another, so the results can be compared directly. The attack is a forged control command. A forger impersonates one microgrid, ``mg1``, and tells another, ``mg2``, to shed 30 percent of its load. The forger has stolen every long-term key, both classical and post-quantum. That is the case that separates a post-quantum signature from a signature made with fresh quantum-distributed key.

.. figure:: ../_static/tutorials/ch07_defense_variants.png
   :alt: Unserved energy and false-allow rate for the four defense variants
   :width: 80%

   EENS and false-allow rate for the four variants in Step 5. Generated from real runs with ``python docs/tutorials/snippets/make_figures.py ch07_defense_variants`` (from the repository root).

In this chapter you will:

* Run the forgery with no defense and see it succeed.
* Add the post-quantum signature defense (``pqc``) and see which signature backend ran.
* Add the quantum digital signature defense (``qds``) and see the forgery rejected.
* Build the augmented chain explicitly from three defenses.
* Compare all four variants in one table, including key use.
* See why QDS does not help against forged commands sent straight to a field relay.

This chapter differs from ``examples/08_pqc_vs_qkd.py`` in two settings, and both are threat-model choices. First, ``allowed_sources=["mg1"]``: ``mg1`` is a real controller that legitimately sends commands to ``mg2``, so a correctly configured access list has to allow it, and the forger impersonates an allowed source. Second, ``forced_shed_frac=0.3``: the forger keeps the command inside normal operating bounds, so it looks like routine dispatch. A blunter forged command, which is the default in ``examples/08``, is caught by the classical ``sl4`` controls alone, so against that attacker classical controls are enough. Run ``examples/08`` to see that case. Only one forged command is sent, so every rate below is out of a single command. The power layer is the pandapower solver, which the quantum measurement defense needs, so most steps are skipped when pandapower is not installed.

Step 1: Undefended
------------------

.. literalinclude:: snippets/ch07_step1.py
   :language: python

Output:

.. literalinclude:: snippets/ch07_step1.out
   :language: text

The one forged command is admitted, so the false-allow rate is 1.00 and the victim loses 0.0559 kWh. We use this as the reference for the other steps.

Step 2: Post-quantum signatures
-------------------------------

``with_defense("pqc")`` adds ML-DSA signatures on commands and an ML-KEM key exchange. The result records which signature implementation ran in ``defense_kpis["pqc_sig_backend"]``. It is ``ml_dsa_65`` when the optional ``dilithium_py`` package is installed, which is the real ML-DSA algorithm. Without it, a keyed stand-in is used instead, and the field says so. This snippet is skipped when the package is missing.

**Quiz 1:** the forger holds every long-term key. Does the post-quantum signature stop the forged command? Answer 1 is at the end of the page.

.. literalinclude:: snippets/ch07_step2.py
   :language: python

Output:

.. literalinclude:: snippets/ch07_step2.out
   :language: text

The backend that ran here is ``ml_dsa_65``, with one 3309-byte signature. The false-allow rate is still 1.00. The signature is valid, because it was made with a stolen long-term key.

Step 3: Quantum digital signatures
----------------------------------

``with_defense("qds")`` signs a command with fresh key from QKD links instead of a long-term key, so stealing the long-term keys does not help the forger.

.. literalinclude:: snippets/ch07_step3.py
   :language: python

Output:

.. literalinclude:: snippets/ch07_step3.out
   :language: text

The command is rejected, the false-allow rate falls to 0.00, and EENS drops to 0.0009 kWh.

Step 4: The augmented chain
---------------------------

There is no single defense called augmented. The combination is written out as a chain: ``sl4`` first, then ``qds``, then ``qma``. ``sl4`` stands for the classical controls at IEC 62443 security level 4, and ``qma`` authenticates measurements with quantum key.

.. literalinclude:: snippets/ch07_step4.py
   :language: python

Output:

.. literalinclude:: snippets/ch07_step4.out
   :language: text

With the classical controls alone, the forged command still gets through, because it stays within normal bounds and comes from a permitted source, so it looks like routine dispatch. Adding QDS and QMA to the chain removes the false allow, with the same EENS as QDS alone.

Step 5: Comparing the four variants
-----------------------------------

The table puts the four variants side by side with the key material each one uses. The pqc row counts the secret bits of the ML-KEM sessions. The QDS rows count the key bits drawn for one signed command: two key pools at 384 bits each.

**Quiz 2:** which variants admit the forged command? Is the answer different for the augmented chain? Answer 2 is at the end of the page.

.. literalinclude:: snippets/ch07_step5.py
   :language: python

Output:

.. literalinclude:: snippets/ch07_step5.out
   :language: text

Undefended and ``pqc`` give the same EENS and the same false-allow rate. ``qds`` and ``augmented`` both reject the command. In this scenario, the extra ``sl4`` and ``qma`` controls add nothing over QDS alone.

Step 6: Where QDS does not reach
--------------------------------

QDS only protects a command where the verifier is reached by QKD links. The Industroyer2 attack from chapter 6 sends IEC-104 commands straight to substation relays, and those relays have no QKD link. The script gives the attacker every long-term key, as before, and then tries five defense settings.

**Quiz 3:** will any of the five settings reject an Industroyer2 command? Answer 3 is at the end of the page.

.. literalinclude:: snippets/ch07_step6.py
   :language: python

Output:

.. literalinclude:: snippets/ch07_step6.out
   :language: text

All five rows are the same: no command is rejected, and EENS is 5.368 kWh. No relay receives an authenticated command in any row. None of these settings authenticates commands at the relays. QDS in particular cannot, because a defense that signs commands with key from QKD links cannot cover a field device that is not on one.

Answers
-------

**Answer 1.** No. The false-allow rate stays at 1.00. The signature is a valid ML-DSA signature made with a stolen key, so verifying it proves nothing about who sent it.

**Answer 2.** Undefended and ``pqc`` admit it. ``qds`` and ``augmented`` reject it, so the answer is the same for the augmented chain.

**Answer 3.** No. All five settings leave ``commands rejected 0 of 5``.

Where next
----------

Continue with :doc:`ch08_extending`. The :doc:`../api/defenses` page lists the registered defenses and their options.
