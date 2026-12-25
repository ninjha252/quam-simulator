Attacks and defenses
====================

This page lists every built-in attack and defense in QuAM. The names are what you pass to ``with_attack`` and ``with_defense``. For options and defaults, call ``quam.list_attacks()`` and ``quam.describe_attack(name)``, or ``quam.list_defenses()`` and ``quam.describe_defense(name)``. In the "Based on" column, "Generic model" marks an attack with no cited source and "QuAM model" marks a defense with no cited source.

Settings that components need
-----------------------------

Several rows below ask for one of these settings:

* **Solver** (``power_backend="solver"``): set it with ``with_power(backend="solver")``. It runs an AC power flow and a weighted least squares (WLS) state estimator, and needs the ``power`` extra.
* **Packet queue** (``comms_backend="ns3"``): set it with ``with_comms(backend="ns3")``. It is QuAM's own queue model, informed by ns-3, in which a backlog carries over from one time step to the next. The default ``layered`` model keeps no backlog.
* **Dynamics** (``dynamics``): set it with ``with_dynamics()``. It simulates how grid frequency changes over time.

"Required" means the component does nothing useful without the setting. "Recommended" means it runs, with less fidelity. ``run()`` checks the settings listed in the component catalog first and raises an error if a required one is missing.

Some attacks also need a provider, which is the code that carries out the attack. You attach it with ``with_provider``, and the preflight check does not notice if it is missing. For ``industroyer2``, ``frostygoop`` and ``stuxnet_replay``::

   provider, anchor, _ = module.extension()   # stuxnet_replay: extension(mode)
   scenario = scenario.with_provider(provider, after=anchor)

Here ``module`` is the matching module in ``quam.threats``. ``ukraine2015`` is set up differently, as its row explains.

Attacks
-------

Commands and controllers
~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``spoof``
     - Injects forged priority commands, as in a replay or man-in-the-middle attack.
     - None
     - Generic model
   * - ``insider``
     - A user with valid credentials sends load-shedding commands. The content varies, so checks for repeated commands do not flag them.
     - None
     - Generic model
   * - ``industroyer``
     - Sends IEC-104 commands that open a breaker, or floods a protection relay with traffic.
     - Recommended: ``comms_backend="ns3"``
     - ESET and Dragos 2017; CVE-2015-5374
   * - ``industroyer2``
     - Opens breakers with direct IEC-104 commands to hardcoded addresses, without a relay flood.
     - Recommended: ``comms_backend="ns3"``. Needs its provider from ``quam.threats.industroyer2.extension()``. Cannot be combined with ``industroyer``.
     - ESET, "Industroyer2" (2022); CERT-UA#4435
   * - ``frostygoop``
     - Writes to controller registers over Modbus/TCP. QuAM maps the write to lost flexible load, which is a modelling choice.
     - Needs its provider from ``quam.threats.frostygoop.extension()``.
     - Dragos, FrostyGoop/BUSTLEBERM (2024)
   * - ``der_fleet``
     - A compromised aggregator curtails a microgrid's inverters (distributed energy resources) through its real, authenticated channel. Message authentication lets these commands through.
     - Required: ``dynamics``
     - Soltan et al., USENIX Security 2018 (generation-side counterpart of MadIoT); IEEE 2030.5 / SunSpec
   * - ``triton``
     - Reprograms the safety instrumented system (SIS) to disable its trip, so a disturbance can run to collapse.
     - Required: ``sis`` (add ``with_defense("sis")``)
     - CISA MAR-17-352-01
   * - ``ukraine2015``
     - A staged campaign: initial access, takeover of the operator screen to open breakers, a communications flood, and blocked recovery.
     - Recommended: ``comms_backend="ns3"``. Set it up with ``quam.threats.ukraine2015.scenario(base)``, then attach the provider from ``extensions()[0]``.
     - E-ISAC/SANS 2016; ICS-CERT IR-ALERT-H-16-056-01

Physical supply and demand
~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``aurora``
     - Opens, or repeatedly recloses, a generator breaker. The lost generation can collapse an islanded microgrid.
     - Required: ``dynamics``
     - INL Aurora Generator Test, 2007
   * - ``madiot``
     - A botnet of high-wattage connected devices raises demand and disturbs grid frequency. Quantum communication defenses do not reduce it.
     - Required: ``dynamics``
     - Soltan, Mittal and Poor, USENIX Security 2018

Measurements and timing
~~~~~~~~~~~~~~~~~~~~~~~

The state estimator flags bad measurements with a chi-squared test. A phasor measurement unit (PMU) takes time-stamped grid measurements and relies on GPS for its clock.

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``fdi``
     - Injects false measurement data that passes the chi-squared test and suppresses protective load curtailment.
     - Required: ``power_backend="solver"``. Cannot be combined with ``gps_spoof`` or ``gps_spoof_multi``.
     - Liu, Ning and Reiter, 2009
   * - ``gps_spoof``
     - Shifts the clock of one PMU. In its stealthy mode the resulting error stays below the chi-squared detection threshold.
     - Required: ``power_backend="solver"``. Cannot be combined with ``fdi`` or ``gps_spoof_multi``.
     - Generic model
   * - ``gps_spoof_multi``
     - Shifts PMU clocks at several buses together. Each shift can stay undetected while their combined effect is larger.
     - Required: ``power_backend="solver"``. Cannot be combined with ``fdi`` or ``gps_spoof``.
     - Generic model
   * - ``stuxnet_replay``
     - Replays recorded normal readings to the operator while a physical change runs (governor mode), or replays data against the estimator (estimator mode).
     - Required: ``dynamics``; estimator mode also needs ``power_backend="solver"``. Needs its provider from ``quam.threats.stuxnet_replay.extension(mode)``. Do not combine governor mode with ``der_fleet``, or estimator mode with ``fdi``, ``gps_spoof`` or ``gps_spoof_multi``.
     - Falliere, Murchu and Chien, W32.Stuxnet Dossier (Symantec, 2011)

Communications
~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``protocol_flood``
     - A botnet floods the links between microgrid central controllers, which can cut off the operator's recovery messages.
     - Recommended: ``comms_backend="ns3"``
     - Ukraine 2015 loss of communications (E-ISAC/SANS)
   * - ``maroochy``
     - Attacks a shared radio segment by jamming it, injecting broadcast messages, or both.
     - Recommended: ``comms_backend="ns3"``
     - Slay and Miller, 2007; MIT/Madnick

Keys and quantum links
~~~~~~~~~~~~~~~~~~~~~~

Quantum key distribution (QKD) produces shared secret keys. The quantum bit error rate (QBER) measures noise on a QKD link.

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``key_exhaust``
     - Raises the QBER so that the supply of secure key runs out.
     - None
     - Generic model
   * - ``quantum_channel_attack``
     - Attacks the QKD hardware channel, by photon-number splitting (which cuts the key rate without raising QBER) or with a Trojan-horse probe.
     - None
     - Brassard et al., 2000; Lo, Ma and Chen, 2005
   * - ``hndl``
     - Harvest now, decrypt later: records key exchanges and reads them once they can be broken. A quantum computer breaks X25519 but not ML-KEM, and QKD keys are not exposed to it.
     - Required: ``pqc``. For a classical link use ``with_defense("pqc", key_exchange="X25519")``.
     - Mosca 2018; Shor 1997; FIPS 203

Defenses
--------

Baseline
~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``none``
     - No defense. Use it as the reference case.
     - None
     - QuAM model

Classical (IEC 62443 security levels)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

These are sets of controls that QuAM assigns to each security level. They are modelled on the standards and are not a statement of certification or compliance. Each level includes the controls of the level below it.

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``sl1``
     - Role-based access control: only listed sources may issue commands.
     - None
     - Modelled on IEC 62443-3-3 and IEC 62351-8
   * - ``sl2``
     - Adds network segmentation, TLS, command authentication, replay protection and traffic rate limits.
     - None
     - Modelled on IEC 62443-3-3, IEC 62351-3 and 62351-5, and IEEE 1815-2012
   * - ``sl3``
     - Adds a firewall that checks commands against the state of the grid, and correlation of events across nodes.
     - None
     - Modelled on IEC 62443-3-3 and IEC 62351
   * - ``sl4``
     - Adds temporary quarantine of an offending source.
     - None
     - Modelled on IEC 62443-3-3 and IEC 62351

Post-quantum
~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``pqc``
     - Post-quantum key exchange (ML-KEM) and command signatures (ML-DSA), with their computing, delay and bandwidth costs. Signatures are checked only if you set ``with_params(pqc_command_signing=True)`` or choose a PQC failure policy (``qkd_failure_policy`` of ``fallback_pqc`` or ``hybrid_pqc``).
     - Optional: ``dilithium_py``. Without it a keyed stand-in signs.
     - NIST FIPS 203 and 204; RFC 8446

Quantum
~~~~~~~

A GHZ link is an entangled link shared by more than two parties.

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``qds``
     - Quantum digital signatures: signs each control command with a one-time tag keyed by QKD bits.
     - None
     - Krawczyk 1994 (universal hashing)
   * - ``qma``
     - Authenticates measurement data with a tag keyed by QKD bits, so injected data from ``fdi`` fails the check.
     - Required: ``power_backend="solver"``
     - QuAM model
   * - ``qss``
     - Quantum secret sharing: a high-impact command needs k of n signers. No built-in scenario supplies the signer shares, so every command at or above the threshold is rejected, including legitimate ones.
     - None
     - QuAM model
   * - ``qba``
     - Byzantine agreement with signed messages: a high-impact command needs a committed agreement among controllers. No built-in scenario runs that round, so every command at or above the threshold is rejected, including legitimate ones.
     - None
     - QuAM model
   * - ``qstt``
     - Quantum-secure time transfer: measures clock offset independently of GPS, to detect spoofing such as ``gps_spoof``.
     - Required: ``power_backend="solver"``
     - QuAM model
   * - ``qcsn``
     - Time-transfer monitors on several buses that correct each covered bus, against ``gps_spoof_multi``. Buses without a monitor stay exposed.
     - Required: ``power_backend="solver"``
     - QuAM model
   * - ``qcka``
     - Conference key agreement: derives one secret key shared by three controllers over a GHZ link. It accounts for the key and does not check commands.
     - Required: ``quantum_ghz_link`` and ``quantum_backend="sequence"``, set with ``with_quantum(backend="sequence", ghz_link=...)``
     - QuAM model
   * - ``qcka_multicast``
     - Sends a coordination command to several controllers, each of which verifies it with the shared conference key.
     - Recommended: ``with_quantum(backend="sequence", ghz4_link=...)``. The analytic quantum backend estimates the key supply by formula. The ``sequence`` backend without ``ghz4_link`` produces no key.
     - QuAM model
   * - ``qsdc_kak``
     - Kak's three-stage protocol, which sends a priority action without a pre-shared key. If the link error rate is too high, the action goes over the classical path instead.
     - Required: ``at_s``, or nothing is sent.
     - Kak 2006
   * - ``mdi_qkd``
     - Measurement-device-independent QKD: stops a detector blinding attack from revealing the key, such as ``spoof`` with ``key_compromise="qkd_blinded"``. Its key-rate penalty is not simulated.
     - None
     - Lo, Curty and Qi, 2012; Lydersen et al., 2010

Physical and local safety
~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``sis``
     - Safety instrumented system: sheds an emergency block of load on a frequency, rate-of-change or overload trip. With ``qma_auth=True``, reprogramming it needs a quantum-keyed tag, which defeats ``triton``.
     - None. Frequency trips act only with ``dynamics``. The overload trip is off by default and needs ``power_backend="solver"``.
     - IEC 61511; IEEE 1547
   * - ``der_local_limits``
     - The inverter itself caps remotely commanded curtailment, whoever sends the command. It bounds the harm from ``der_fleet``.
     - None
     - QuAM model

Deprecated names
~~~~~~~~~~~~~~~~

These names still run so that older results can be reproduced. Their settings are not equal to those of the replacements.

.. list-table::
   :header-rows: 1
   :widths: 18 42 22 18
   :class: wrap-table

   * - Name
     - What it does
     - Needs
     - Based on
   * - ``hardened``
     - Older classical bundle. Use ``sl3`` in new work.
     - None
     - QuAM model
   * - ``hardened_strong``
     - Older, stricter classical bundle. Use ``sl4`` in new work.
     - None
     - QuAM model

Using a name in a scenario
--------------------------

This example reads the description of ``spoof``, then runs it against ``qds``. It prints the fraction of forged commands that were admitted.

.. code-block:: python

   import quam

   info = quam.describe_attack("spoof")
   print(info["summary"])
   print(sorted(info["options"]))

   scenario = (
       quam.Scenario(name="spoof-vs-qds", horizon_s=60)
       .with_attack("spoof", controller="mg1", victim="mg2", start_s=10)
       .with_defense("qds")
   )
   result = scenario.run()
   print(result.defense_kpis["false_allow_rate"])

See also :doc:`tutorials/ch06_attacks`, :doc:`tutorials/ch07_defenses` and :doc:`extending`.
