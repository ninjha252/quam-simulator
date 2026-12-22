<!-- SPDX-License-Identifier: BSD-3-Clause -->

# Runnable examples

Authors: Nitin Jha, Prateek Paudel and Abhishek Parakh.

Run these commands from the repository root with Python 3.11 or later. Each script accepts `--seed N` and `--out DIR`. The default seed is 7. With no `--out`, the script writes its JSON result to a temporary directory. Printed summaries are stable for a fixed seed. Run times below were measured on one local machine and are guides, not limits.

| File | What it shows | Extra needed | Approx. time | Exact command |
| --- | --- | --- | ---: | --- |
| `01_minimal.py` | A `Scenario` and typed `Result` | None | 0.2 s | `python3.11 examples/01_minimal.py` |
| `02_batch_ci.py` | Four seeds and a 95% mean interval | None | 0.7 s | `python3.11 examples/02_batch_ci.py` |
| `03_parameter_sweep.py` | QBER input against key supply | None | 0.2 s | `python3.11 examples/03_parameter_sweep.py` |
| `04_attack_defense.py` | Forged command with and without QDS | None | 0.2 s | `python3.11 examples/04_attack_defense.py` |
| `05_qkd_supply.py` | Three analytic QKD protocols | None | 0.2 s | `python3.11 examples/05_qkd_supply.py` |
| `06_qds_protocol.py` | QDS decision ledger | None | 0.2 s | `python3.11 examples/06_qds_protocol.py` |
| `07_comms.py` | Queue delay, loss, and packet flood | None | 0.2 s | `python3.11 examples/07_comms.py` |
| `08_pqc_vs_qkd.py` | Modeled PQC and QDS under stolen long-term keys | None | 0.2 s | `python3.11 examples/08_pqc_vs_qkd.py` |
| `09_hybrid_packet.py` | M1 to M5 packet round trip and resource ledger | `cryptography` | 0.1 s | `python3.11 examples/09_hybrid_packet.py` |
| `10_config_archetype.py` | Run a scenario archetype from JSON | None | 0.2 s | `python3.11 examples/10_config_archetype.py --config examples/configs/campus.json` |
| `11_lab_single_layer.py` | `quam.lab` chain, QKD supply, MAC, and frequency response | None | 0.3 s | `python3.11 examples/11_lab_single_layer.py` |
| `extend_custom_attack.py` | Register a provider and compare dropout rates | None | 0.2 s | `python3.11 examples/extend_custom_attack.py` |
| `small_experiment.py` | Four short public API studies | None | 0.2 s | `python3.11 examples/small_experiment.py` |
| `register_and_run_qkd_protocol.py` | Register a user protocol and try the executable substrate | SeQUeNCe worker with numpy for execution | 12 to 15 s with the SeQUeNCe worker | `python3.11 examples/register_and_run_qkd_protocol.py` |
| `toy_qkd_protocol.py` | Show the worker-imported protocol definition | SeQUeNCe worker with numpy for execution | 0.1 s directly | `python3.11 examples/toy_qkd_protocol.py` |

The ns3 communications backend is an in-process model informed by ns-3, not a live ns-3 link. `09_hybrid_packet.py` reports incremental resource costs per mode. Shared HTTP and TLS framing is accounted under M0. Its M2 key exchange and M5 quantum channel are modeled paths. `02_batch_ci.py` uses a symmetric mean interval, so its lower bound may be negative even when observed EENS is nonnegative.

## Scenario files

`configs/campus.json`, `configs/industrial.json`, `configs/remote_island.json`, and `configs/corridor.json` are small scenario archetypes. `configs/campus.yaml` is a YAML twin and needs the optional `yaml` package. The CLI accepts the file as a positional argument, for example `python3.11 -m quam run examples/configs/campus.json`. The numbered config example loads JSON with `Scenario.from_dict`. You can select another archetype with `--config`.

## Notebooks

`notebooks/quickstart.ipynb` introduces `Scenario` and `Result`. `notebooks/hybrid_packet.ipynb` performs a local packet round trip using a test sealer. Both notebooks have cleared outputs. Notebook software is needed only to open them; the code cells use the standard library plus QuAM.
