# QuAM v2: Networked Microgrid: Architecture & Composable Network Model

The saved "map" + the research behind it. Diagram: `networked_microgrid_map.svg` (this folder).
Sources at the bottom.

## 1. The picture: who talks to whom

A **networked (multi-)microgrid** is three coupled layers:

- **Coordination (tertiary):** DERMS / DSO: dispatch, markets, minutes to hours.
- **Networked control (secondary):** one **MGCC** per microgrid; MGCCs form a **peer group** (centralized coordinator *or* distributed consensus) exchanging setpoints/frequency/voltage over inter-MGCC links; seconds–minutes.
- **Inside each microgrid:** **field & measurement** (DER controllers/primary-droop, IEDs/relays, PMUs → PDC) and the **power system** (DERs: PV·Wind·SMR·BESS, loads, PCC/tie-line). Primary control is local (µs–ms).

The physical/electrical structure (PCC → microgrid bus → DERs on their own buses via R–L admittances, PMUs streaming V/I phasors) follows Hu & de Callafon (IJEPES 2023).

## 2. Communication protocols & timing (the edges)

| Flow | Protocol | Latency budget | Tier |
|---|---|---|---|
| Field trip/interlock (IED↔IED) | **GOOSE** (IEC 61850) | **≤ 3 ms** (Type 1A) | primary |
| Sampled V/I (sensor→IED) | **Sampled Values (SV)** | sub-ms streaming | primary |
| PMU → PDC → MGCC | **IEEE C37.118** | 10–100 ms, time-synced | secondary (WAMS) |
| MGCC ↔ field devices | **MMS** (IEC 61850) | 100 ms – 1 s | secondary |
| DERMS/DSO ↔ MGCC ↔ DER | **DNP3 / IEEE 2030.5** | seconds–minutes | tertiary |

Time sync: **IEEE 1588 PTP** / GPS. Bandwidth is modest (~KB/s per edge); the constraint is *latency class*, not throughput.

## 3. Attack surface → quantum primitive

| Surface | Threat | Quantum primitive |
|---|---|---|
| Inter-MGCC / DERMS control link | eavesdrop, spoof commands | **QKD** + **QSDC** (keyless emergency cmds) |
| MGCC multicast to a group | forged group commands | **QCKA** (conference key agreement) |
| Insider at MGCC | valid-signature malicious cmds | **QDS** (non-repudiable signatures), **QSS** k-of-n |
| PMU telemetry | false-data injection (FDI) | **QRNG** challenge, **Q-BA** Byzantine consensus |
| PMU time source (GPS) | time-sync spoofing | **QSTT** (quantum time transfer) |
| QKD key pool | key-exhaustion flood | **QSDC** (no key consumed) |

## 4. How the quantum network simulator "looks like": SeQUeNCe

SeQUeNCe (Argonne, open-source, Python+C++, discrete-event) is itself a **composable network builder**, which is the model QuAM v2 adopts. Five-module stack you extend:

| Building block | Compose with it |
|---|---|
| **Nodes**: `QuantumRouter`, `BSMNode`, end nodes | vertices; routers carry quantum memories + full protocol stack |
| **Hardware**: memories, detectors, sources, `QuantumChannel` (fiber loss/delay), `ClassicalChannel` (RTT) | physical components, parameterized per device |
| **Protocol stack**: entanglement generation→purification→swapping, resource mgmt, network mgmt, application | layers to swap/subclass → **develop new protocols** |
| **Topology**: JSON (`starlight.json`) or programmatic; `draw_topo.py` | **build the network**; quick scenario swaps by editing JSON |
| **Timeline** (DES engine) | runs it all; Python interface |

Ships BB84 + entanglement examples. Chosen over **NetSquid** (non-commercial license) and **QuISP** (OMNeT++/C++) for being open-source + Python-first with a real protocol-dev SDK.

## 5. QuAM v2 composable network model (what we build)

Mirror SeQUeNCe's pattern for the *classical* cyber layer, and federate the *quantum* layer to SeQUeNCe behind `QuantumLinkProvider`:

- **Typed components** (`quam/net/`): nodes `{DER_CTRL, IED, PMU, PDC, MGCC, DERMS}`, links `{ETHERNET, FIBER, SERIAL, QUANTUM_CHANNEL}`, each carrying protocol + latency budget from §2.
- **Topology builder** (programmatic + YAML/JSON, like `starlight.json`): declare components → wire → get a network. `CommsProvider` simulates classical delivery over it; `QuantumLinkProvider` federates the quantum-channel subset to SeQUeNCe.
- **Protocol SDK** (`quam/proto/`): subclass a `Protocol` base to add classical or quantum protocols without touching the core, so future users develop new microgrid quantum protocols.

This is the network model implemented in `quam/net/`.

## Sources
- SeQUeNCe: Argonne (anl.gov/sequence-simulator-of-quantum-network-communication); paper arXiv:2009.12000; github.com/sequence-toolbox/SeQUeNCe (+ SeQUeNCe-Examples).
- Reviews: arXiv:2408.11993 (Simulators for Quantum Network Modelling, 2024); arXiv:2510.00203 (Software for Designing/Operating Quantum Networks, 2025).
- Microgrid comms: IEC 61850 GOOSE/SV/MMS; IEEE C37.118; DNP3; IEEE 2030.5; IEC 61850 message performance classes (GOOSE Type 1A ≤3 ms).
- Power structure: Hu & de Callafon, "Modeling microgrid power flow dynamics with covariance based realization," IJEPES 153 (2023) 109279.
