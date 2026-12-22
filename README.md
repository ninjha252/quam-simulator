# Quantum Augmented Microgrid (QuAM) Simulator

[![CI](https://github.com/ninjha252/quam-simulator/actions/workflows/ci.yml/badge.svg)](https://github.com/ninjha252/quam-simulator/actions/workflows/ci.yml)
[![BSD 3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

QuAM studies how quantum communication, cyber attacks, message delivery, and
control decisions affect microgrid operation. Its analytic path needs no
third-party runtime packages. Optional packages enable AC power flow, YAML
configuration, and plots. The `ns3` communications backend is an ns-3-informed
in-process model; a live ns-3 link is future work.

## Install

From the repository root, run `python -m pip install -e .`. For optional
scientific features, run `python -m pip install -e '.[power,yaml,viz]'`.

The `crypto` extra provides the cryptography and SymPy packages used by the
classical-cryptography break demonstration and the hybrid packet modes; those
features are skipped when the packages are absent.
The `verify` extra provides SciPy and psutil for the reference verification
checks and the benchmark command. The `ml` extra provides scikit-learn, spaCy,
Transformers, PyTorch and Qiskit for the learned hybrid policy,
entity-recognition training and the Shor demonstration; it is a large download
and is not included in `full`.

## Quickstart

```python
import quam
scenario = quam.Scenario(name="demo", horizon_s=60)
scenario = scenario.with_comms(backend="ns3")
scenario = scenario.with_attack("industroyer", mode="iec104")
scenario = scenario.with_defense("qds")
result = scenario.run()
print(result.eens_kwh)
print(result.false_allow_rate)
print(result.backend)
print(result.quantum_backend)
```

Run `python -m quam info` to inspect available backends, and
`python -m quam list attacks` to inspect the attack catalog. The research
guide is in `docs/`. A hosted documentation link will be added after the site
is created.

## Cite and license

Use [CITATION.cff](CITATION.cff) when citing this software. The authors are
Nitin Jha, Prateek Paudel and Abhishek Parakh. Nitin Jha
(nitinjha252@gmail.com) and Abhishek Parakh (aparakh@kennesaw.edu) are at
Kennesaw State University. The simulator is
licensed under the [BSD 3-Clause License](LICENSE).
