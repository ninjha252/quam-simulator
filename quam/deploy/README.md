# QuAM Deployment Layer - model your own microgrid

Describe a **specific microgrid installation** as YAML - its real DER portfolio,
custom feeder, and control/comms architecture - and run cyber + energy
experiments on it **before installing any hardware**. This is the "deployment
backbone": a pre-feasibility, first-pass modeling tool.

> **Honest scope.** This is a per-tick **steady-state** AC power-flow + energy
> balance, **not** a digital twin, dynamic/EMT model, or protection-coordination
> study - treat outputs as first-pass adequacy/risk signal. The **classical
> cyber + energy** side is deployment-relevant today; the **quantum defenses**
> (QKD/QDS/QSS/Q-BA/QSTT) model a *forward-looking* "if these control links were
> quantum-secured" upgrade, not what vendors ship now.

## Quick start

```python
from quam.deploy import run_deployment
summary = run_deployment("quam/deploy/examples/campus.yaml")
print(summary["served_kwh"], summary["eens_kwh"], summary["bus_voltage_min"])
```

Two worked, realistic-but-generic archetypes ship in `examples/`:
`campus.yaml` (3-building campus microgrid; the vehicle for the multi-party
quantum defenses) and `ci.yaml` (single commercial/industrial site).

## The spec (YAML → `DeploymentSpec`)

```yaml
name: my_site
seed: 7
horizon_s: 3600.0            # sim length (s)
step_s: 1.0
power_backend: solver        # "solver" (pandapower AC flow + bus voltages) | "analytic" (fast)
quantum_backend: analytic    # "analytic" | "sequence" (live SeQUeNCe quantum substrate)

feeder:                      # ONE of: inline custom | catalog | import
  buses:  [{name: pcc, vn_kv: 20.0}, {name: b1, vn_kv: 20.0}]
  lines:  [{name: l0, from_bus: pcc, to_bus: b1, length_km: 0.5, r: 0.4, x: 0.3, c_nf: 0.0, max_i_ka: 1.0}]
  pcc: pcc
  injection_scale: 10.0
  # OR:  catalog: cigre_mv | case33bw | mv_oberrhein   (curated feeders)
  # OR:  import_ref: {format: json|excel|mpc|ppc, path: my_feeder.json}

microgrids:                  # names MUST be mg0, mg1, ... (the codebase convention)
  - name: mg0
    bus: b1                  # default host bus for this microgrid's DERs
    load: {base_load_kw: 400, critical_load_kw: 250, flexible_load_kw: 100, import_cap_kw: 150}
    ders:                    # heterogeneous portfolio (a list of DER units)
      - {kind: solar,       role: generator, capacity_kw: 500, bus: b1}
      - {kind: battery,     role: storage,   capacity_kw: 250, params: {capacity_kwh: 500, init_kwh: 250}}
      - {kind: fuel_cell,   role: generator, capacity_kw: 200, params: {availability: 0.92}}
      - {kind: diesel,      role: generator, capacity_kw: 400,
         params: {ramp_rate_frac_per_s: 0.0167, min_load_frac: 0.30, fuel_tank_kwh: 20000}}
      - {kind: ev_charging, role: load,      params: {n_ports: 20, port_kw: 7.2, peak_hour: 13, controllable: true, max_defer_frac: 0.2}}  # cap = 20*7.2 = 144 kW

comms:
  coordination: consensus    # centralized (star) | decentralized (ring) | consensus (mesh)
  size_tier: ieee13          # per-microgrid comms device density (ieee13|ieee34|ieee123)
  qkd_links: [mg0-mg1]       # inter-MGCC links that are QKD-capable (forward-looking)

threat:   {}                 # OPTIONAL - reuse the existing threat vocab (see below)
defense:  {}                 # OPTIONAL - reuse the existing defense vocab (see below)
```

### DER kinds (`kind` → required `role`)
| kind | role | key `params` (cited physics) |
|---|---|---|
| `solar` | generator | `time_of_day_h`, `latitude_deg`, cloud model (Aguiar-Collares-Pereira) |
| `wind` | generator | `mean_speed_ms`, `turbulence_intensity` (IEC 61400-1 O-U) |
| `smr` | generator | `availability`, `ramp_rate_frac_per_min` (IAEA / NuScale) |
| `fuel_cell` | generator | `availability` (SOFC, IEA ~60% LHV; **must-take** baseload) |
| `diesel` / `gas` | generator | `ramp_rate_frac_per_s` (NFPA-110 ~0.0167), `min_load_frac`, `fuel_tank_kwh` (**dispatchable follower**) |
| `battery` | storage | `capacity_kwh`, `init_kwh`, `max_charge_kw`, `max_discharge_kw` |
| `ev_charging` | load | `n_ports`·`port_kw`→capacity (SAE J1772), `peak_hour`, `controllable`+`max_defer_frac` (aggregate DR deferral). **Aggregate diurnal-bell model - no per-vehicle SOC / arrival-departure; `controllable` shaves `max_defer_frac` of peak, it is NOT SOC-aware scheduling; V2G out of scope** |

**Dispatch order (per microgrid):** must-take renewables + fuel cell →
dispatchable diesel/gas gensets **follow the residual deficit** (ramp- and
fuel-limited) → grid import → battery. EV charging adds to (non-critical) load.

### Threats & defenses (reuse the existing vocabulary - do NOT invent new names)
- **Threats** (`threat:` block): `attacks: [insider|fdi|gps_spoof|...]` plus the
  per-threat config (`insider: {controller, victim, subtle_shed_min, ...}`,
  `gps_spoof: {...}`, `fdi: {...}`), and `attack_start_s`/`attack_end_s`.
- **Defenses** (`defense:` block): `command_signing: qds`,
  `catastrophic_command_threshold: {forced_shed_frac_min, k, n}` (QSS),
  `byzantine_agreement: {f}` + `byzantine_agreement_threshold: {forced_shed_frac_min}` (Q-BA),
  `qstt: {enabled: true}` (QSTT). The multi-party defenses (QSS/Q-BA) need ≥2–3
  microgrids - the campus archetype is their vehicle.

## Validation
Every spec is validated (`quam.deploy.validate.validate_or_raise`) with clear,
all-at-once error messages: unknown DER kind, non-positive capacity, EV
mislabeled as a generator, battery missing `capacity_kwh`, a DER on a
nonexistent bus, a custom feeder without a PCC or with dangling lines, bad
microgrid naming, etc.

## Worked example: a real attack, a quantum defense, on YOUR site
```python
from quam.deploy import run_deployment
from quam.deploy.spec import DeploymentSpec

spec = DeploymentSpec.from_yaml("quam/deploy/examples/campus.yaml")
base = run_deployment(spec)["eens_kwh"]                      # baseline

spec.threat = {"attacks": ["insider"], "attack_start_s": 20, "attack_end_s": 100,
               "insider": {"controller": "mg0", "victim": "mg1",
                           "subtle_shed_min": 0.75, "subtle_shed_max": 0.75}}
attacked = run_deployment(spec)["eens_kwh"]                  # a compromised MGCC forges a catastrophic shed

spec.defense = {"byzantine_agreement": {"f": 1},
                "byzantine_agreement_threshold": {"forced_shed_frac_min": 0.5}}
defended = run_deployment(spec)["eens_kwh"]                  # Q-BA rejects the forged decision
# base ≈ defended  <  attacked   → the quantum defense closed the attack's harm
```

See the deployment tutorial in `docs/tutorials/deployment.rst`.
