Quantum noise
=============

Kraus operators and distance-composed noise parameters use NumPy. These
interfaces can be used independently of a running SeQUeNCe worker.
The worker-only NoisyQuantumChannel and InterceptResendEve interfaces require
the separate Python 3.12 SeQUeNCe environment and are not imported here.

quam.quantum.noise.kraus
------------------------

.. automodule:: quam.quantum.noise.kraus
   :members: amplitude_damping, phase_damping, bit_flip, phase_flip, depolarizing, compose_kraus, check_completeness, build_kraus, apply_density, sample_trajectory
   :undoc-members:

quam.quantum.noise.noise_model
------------------------------

.. automodule:: quam.quantum.noise.noise_model
   :members: NoiseModel, compose_over_km
   :undoc-members:
