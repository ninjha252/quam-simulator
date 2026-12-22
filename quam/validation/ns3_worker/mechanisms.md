## 4. Mechanisms

Every difference between QuAM and ns-3 in section 3 is traced to a mechanism below. Numbers are C37.118, 10 seeds, window t = 20 to 120 s, from the tables above (`quam_layered` = L, `quam_persistent_queue` = P, headline `ns3_burst_prio` = N). Nothing was tuned to close a gap.

### 4.0 Which backend the results use

* **Default.** A scenario runs `LayeredCommsProvider` unless it opts in. The persistent queue (`Ns3CommsProvider`, a QuAM class with no ns-3 code) is selected by `params["comms_backend"] == "ns3"`, set through `Scenario.with_comms("ns3")` (`quam/comms/ns3_provider.py` line 3, `quam/api.py`).
* **Below saturation the two backends answer differently, and ns-3 agrees with one or the other depending on how arrivals are read.** At rho 0.51 the layered backend gives 53.00 ms: it matches the paced ns-3 reading (55.04 ms) but not the burst reading (574.40 ms). The persistent queue gives 567.00 ms and matches the burst reading (error -1.3%). At rho 0.90 the same holds (layered 66.00 ms against paced 57.32 ms and burst 966.56 ms; persistent queue 951.00 ms). The burst reading is the one QuAM's own flood provider produces, because it emits a whole tick at one instant (4.2).
* **Which scenarios use which backend** (grep of `quam/paper/*.py`, `with_comms`):
  * `ns3` persistent queue: `sl_matrix` rows industroyer, maroochy and protocol_flood (the matrix is also the base of `four_arm`, whose extra industroyer cases use `ns3` too); `experiments` rows Industroyer, Protocol flood (recovery-channel DoS) and Maroochy; the `sweet_spot` scenarios; the `experiments` E1 `ns3` arm.
  * layered (no `with_comms`, the default): the insider, FDI and other rows of `sl_matrix` and `experiments` that have no flood or Industroyer traffic, the `qday` scenarios, and the E1 `layered` arm.
  * Only E1 runs a flood under both backends, so E1's layered-versus-ns3 difference mixes two effects: the backend, and the arrival reading in 4.2.
* **What this means for the flood results.** The flood rows set `with_comms("ns3")` and use the shipped flood intensity (2 messages of 256 000 B per pair per tick, the rho 4.10 regime here). In that regime every model, ns-3 included, says control traffic in the flooded direction misses its deadline (4.4), so the qualitative flood conclusion is supported. Three caveats follow from this study: (a) QuAM reports starvation as loss where ns-3 shows late delivery, so a loss figure from the persistent queue is not an ns-3 prediction; (b) the shared undirected load account (4.3) overstates damage to reverse-direction traffic; (c) the study compared a 3-node inter-MGCC backbone, while the experiment scenarios use 4 microgrids, so topology size was not validated, and EENS and other downstream metrics were not compared with ns-3. A result below saturation would depend on the backend and the arrival reading. I did not find a flood scenario below saturation among the builders listed above.

### 4.1 What agrees

* **Latency and loss without load.** Normal scenario, both directions: L 52.00 ms, P 55.00 ms, N 51.84 ms. Loss is 0.50% (L, P, N) forward and 0.33% / 0.33% / 0.40% reverse, with overlapping Wilson intervals. The 0.16 ms gap L to N is the sum of two things: ns-3 adds 30 B of UDP, IP and PPP headers to every packet (230 B on the wire instead of 200 B, +0.24 ms), and QuAM reports whole milliseconds (50 ms + 1.6 ms serialization = 51.6, shown as 52).
* **Link failure and rerouting.** With mg0-mg1 absent, mg0 <-> mg1 traffic takes two hops. Mean delay forward L 68.83, P 77.14, N 70.27 ms; p95 103.0, 116.0, 103.68 ms. Deadline-miss is 33.5% in L, P and N: the rerouted pairs (one third of all pairs) miss the 100 ms deadline in both simulators. The conclusion (reroute breaks C37.118) is the same. P is 12 ms above N at p95 for the reason in 4.3.
* **Per-message loss versus per-packet loss.** Control messages are one packet each, so QuAM's per-message Bernoulli and ns-3's per-packet `RateErrorModel` are the same event. The flood messages are fragmented in ns-3 (256 000 B is 174 packets), where the two definitions differ; the study measures control messages only.
* **Instrument cross-check.** ns-3's own FlowMonitor and the per-message trace agree to within 2.4 ms in every scenario below starvation (section 3, FlowMonitor table). Under starvation (rho 4.10) FlowMonitor declares packets older than its 10 s `MaxPerHopDelay` lost and drops them from its statistics, so it reports 34% loss where the trace shows 1.1% (the packets do arrive, late). The trace is used.

### 4.2 Where QuAM and ns-3 differ because of how arrivals are read

QuAM turns a tick's offered bytes into a closed-form or fluid term; it has no sub-tick time. The same offered load can be read as a burst at the tick boundary (QuAM's emission instants) or as a constant rate. The headline replay is the burst, as asked, because it makes the traffic identical in both simulators. Sensitivity variants show how much the reading matters.

| scenario (forward, C37.118) | L | P | N burst | paced | paced fifo |
|---|---|---|---|---|---|
| rho 0.51 mean ms | 53.00 | 567.00 | 574.40 | 55.04 | 55.04 |
| rho 0.90 mean ms | 66.00 | 951.00 | 966.56 | 57.32 | 57.32 |

* **P matches the burst reading, L matches the paced reading.** P adds the bytes standing ahead in the queue: at rho 0.51 the flood puts 64 000 B ahead of control at the start of each tick, 64 000 B / 125 000 B per s = 512 ms, and P reports 567 ms against N 574.4 ms (error -7.4 ms, -1.3%). L uses a memoryless M/M/1-style term of the tick's utilisation, which gives 53 ms and sits near the paced ns-3 (55.04 ms, error -2.0 ms). At rho 0.90 the errors are P -15.6 ms (-1.6%) against the burst and L +8.7 ms against the paced replay, but L is 900 ms below the burst. Which one is "right" is not decided by ns-3: it depends on how traffic arrives inside a tick, and QuAM's own flood provider emits all messages of a tick at once, which is the burst reading.
* **Strict priority is not protection in a burst.** The flood is priority 100, above the control classes (70 and 60). When flood and control arrive at the same instant the flood is served first, so a control message waits for the whole burst. The ns-3 headline lists same-instant messages by priority to follow this rule. Listing them in QuAM's emission order instead (control first; variant `ns3_burst_cf_prio`) gives 51.84 ms at rho 0.51 and 0.90, because the first packet handed to the device queue takes the wire and priority only orders the packets behind it. This is a tie-order artefact of the replay, not a QuAM property. It is disclosed here because it moves the headline result by 520 ms at rho 0.51; the paced and `paced_fifo` variants do not depend on tie order.
* **FIFO and priority queue discs give the same numbers below saturation** (paced and paced fifo columns, rho 0.51 and 0.90), because with no standing queue there is nothing for priority to reorder. They differ only at rho 4.10 (section 2): paced fifo loses 87.5% of control packets (buffer full of flood), paced prio delivers them late.

### 4.3 Shared undirected load account (QuAM) versus full duplex (ns-3)

QuAM books load per undirected link (`quam.comms.network.link_key`), so traffic in both directions shares one capacity and one queue. The flood runs forward only. In ns-3 each direction is separate.

| scenario (C37.118, reverse direction, never flooded) | L | P | N |
|---|---|---|---|
| normal mean ms | 52.00 | 55.00 | 51.84 |
| rho 0.51 mean ms, miss | 53.00, 0.4% | 567.00, 100.0% | 51.84, 0.4% |
| rho 0.90 mean ms, miss | 66.00, 0.4% | 951.00, 100.0% | 51.84, 0.4% |
| rho 4.10 mean ms, miss | 380.00, 100.0% | n/a, 100.0% | 51.84, 0.4% |

* Reverse traffic is never touched by the forward flood in ns-3 (51.84 ms in every flood scenario, miss 0.4%), but QuAM charges it for the flood: P reports a 100% miss at rho 0.51, L a 100% miss at rho 4.10 with 94.3% loss.
* The same sharing explains the +3.16 ms of P in the normal scenario: the opposite-direction control message of the same priority counts as bytes ahead (about 1.6 ms of serialization at 1 Mbit/s) and the tick's other messages add the rest. This is consistent with the code but was not isolated by a separate run.
* **This changes a deadline-miss conclusion** (reverse direction, P at rho 0.51 and 0.90; L at rho 4.10). Full-duplex links are planned as a follow-up.

### 4.4 Saturation (rho 4.10, QuAM's shipped default)

* **Both simulators say control traffic in the flooded direction misses its deadline** (miss 100% in L, P and N). They disagree on how: L drops 95.0% of control messages (its `congestion_drop_p` applies to every message crossing the link), P drops 100% (its 150 000 B persistent queue overflows), N drops 0.43% and delays the rest by a mean of 51.9 s.
* The ns-3 mechanism is starvation by strict priority: the flood alone offers 4.1 times the link rate, so the lower-priority band is never served until the flood ends at t = 120 s. Each 100-packet band receives about one control packet per second per flow, so it holds the arrivals of the whole flood window and packets wait instead of being dropped. A deployment that is starved sees late delivery, not loss; QuAM models it as loss. For a deadline metric the outcome is the same, for a loss metric it is not.

### 4.5 Jitter

QuAM's per-message delay is a deterministic function of the tick (its optional jitter is off and compared off), so jitter is 0.00 ms in every QuAM row. The headline burst replay in ns-3 is also near 0 (0.00 ms), because every tick repeats the same arrival pattern. When arrivals are not aligned (paced variant) ns-3 jitter is emergent: 4.14 ms at rho 0.51 and 4.28 ms at rho 0.90, from control packets finding a flood packet in service (up to 12 ms for one 1500 B packet at 1 Mbit/s). Under starvation it is 1002 ms. QuAM does not produce jitter from load, only from its declared uniform 0 to 15 ms per hop option, which was not injected into ns-3. Jitter is therefore the metric where the two models differ in kind and not only in size.

### 4.6 Summary of mechanisms

| mechanism | direction of effect | where |
|---|---|---|
| UDP, IP, PPP headers in ns-3 | ns-3 +0.24 ms per packet | 4.1 |
| QuAM whole-millisecond rounding | QuAM +0.4 ms, order of 0.5 ms | 4.1 |
| arrival reading (burst or constant rate) | up to 900 ms at rho 0.90 | 4.2 |
| strict priority, flood above control | control waits the full burst | 4.2 |
| shared undirected load account | QuAM overstates reverse delay and miss | 4.3 |
| starvation versus drop | loss differs, miss agrees | 4.4 |
| deterministic delay | jitter 0 in QuAM | 4.5 |
