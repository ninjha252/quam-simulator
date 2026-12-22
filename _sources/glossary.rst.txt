Glossary
========

.. glossary::

   AC power flow
      A steady-state electrical solve for voltages and flows, optional through
      the pandapower backend.

   DER
      Distributed energy resource. Deployment portfolios include generation,
      storage, and EV charging load.

   EENS
      Energy expected not served, reported in kWh. QuAM summaries integrate
      unserved load over a run; batches summarize variation across seeds.

   MGCC
      Microgrid central controller, represented in the communication topology.

   PCC
      Point of common coupling. A custom feeder declares its PCC bus.

   QBER
      Quantum bit error rate, a link-quality quantity that affects key supply.

   QKD
      Quantum key distribution. QuAM supports analytic protocol curves and an
      optional separate SeQUeNCe-backed provider.

   QDS
      Quantum digital signature, used in the command-authentication path.

   QSS
      Quantum secret sharing, used for threshold authorization mechanisms.

   QMA
      QKD-authenticated measurement integrity in the model's authentication path.

   QSTT
      Quantum-secure time transfer, represented by clock-offset observables.

   PQC
      Post-quantum cryptography. Cost models and modeled algorithms must be
      distinguished from a production cryptographic implementation.

   NER
      Named entity recognition, used to classify sensitive text in XML leaves.

   ROCOF
      Rate of change of frequency, reported by the transient dynamics path.

   UFLS
      Under-frequency load shedding, a modeled protective response.

   Provider
      A component with setup and step methods that exchanges values through
      WorldState at synchronization barriers.

   Seed
      Input to reproducible random streams. Record it with the scenario and
      actual backends for repeatable experiments.
