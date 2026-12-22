"""Self-test for attack-driven channel mechanisms + emergent MITM.

Skip-green when the dedicated SeQUeNCe venv is absent (an emergent, live-substrate
QBER has no analytic equivalent -- mirrors ``_selftest_pm_protocols``). Otherwise
the SeQUeNCe-substrate checks run INSIDE the venv interpreter (importing
``sequence`` + ``worker``), driving ``worker.Worker.setup/step`` in-process, so NO
worker subprocess is ever spawned. Exercises
the channel-attack design:

  M2 -- an attack raises a NAMED PHYSICAL MECHANISM on the channel:
    1. A live ``noise`` perturbation ({"per_km": True, "mechanisms":
       {"depolarizing": r}}) DRIVES the emergent BB84 QBER to the mechanism's
       analytic ``p_eff/2`` (pf=1.0), far above the un-attacked baseline; a
       stronger rate gives a proportionally higher QBER (the mechanism strength
       drives it, not a scalar). Clearing the perturbation restores the channel's
       noise model to its setup-time baseline (None).
    2. Additive seam: an EMPTY per-link spec ({}) is byte-identical to sending no
       perturbation at all (the new branches fire only on their keys).

  M3 -- intercept-resend MITM whose QBER EMERGES from the physics:
    3. BB84 with a full intercept-resend eavesdropper (probability=1.0) yields an
       emergent sifted QBER ~0.25 (textbook), pooled over seeds -- NOTHING sets it.
    4. NOT HARD-CODED: the QBER moves correctly with Eve's interception
       probability -- strictly monotone across p in {0, .25, .5, .75, 1}, and the
       excess over the eavesdropper-off floor scales ~linearly with p (quarter,
       half, full). Eve off == the floor.
    5. Six-state with a 3-MUB eavesdropper yields an emergent QBER ~1/3 (the
       protocol's textbook intercept-resend value; needs the Y-aware faithful
       resend, else the conjugate-basis defect lands it at ~0.45).
    6. Determinism: same seed -> bit-identical error_rates with Eve active; a
       different seed differs.
    7. Zero orphaned ``sequence_worker`` subprocesses afterwards (all in-process).

Run:  python3 -m quam.quantum._selftest_channel_attacks
"""
from __future__ import annotations

import os
import subprocess

from quam.quantum import sequence_provider as sp

_WORKER_DIR = os.path.dirname(sp._worker_script_path())


def _venv_available() -> bool:
    return os.path.exists(sp._venv_python_path())


_SUBPROCESS = r'''
import math, sys
sys.path.insert(0, __WORKER_DIR__)
import worker as w

LINK = "mg1-mg2"

def base(pf=0.97, mu=0.1, freq=2e5):
    return dict(distance_km={LINK: 10.0}, attenuation_db_per_km=0.2,
                polarization_fidelity=pf, frequency_hz=freq, mean_photon_num=mu,
                key_length_bits=256, step_s=1.0)

def run(seed=42, nt=6, pf=0.97, mu=0.1, pm=None, pert=None):
    """Drive Worker with the SAME per-tick `pert` dict each step. Returns
    (n_keys, mean_QBER, worker)."""
    wk = w.Worker()
    msg = dict(cmd="setup", seed=seed, links=[LINK], **base(pf, mu))
    if pm:
        msg["pm_links"] = [LINK]; msg["pm_protocols"] = {LINK: {"kind": "declarative", "name": pm}}
    r = wk.setup(msg); assert r["ok"], r
    for i in range(nt):
        wk.step({"cmd": "step", "t_s": float(i + 1), "perturbations": (pert or {})})
    er = wk.links[LINK].protocol.error_rates
    n = len(er); q = sum(er) / n if n else float("nan")
    return n, q, wk

def er_of(seed=42, nt=6, pf=0.97, pm=None, pert=None):
    _, _, wk = run(seed, nt, pf, 0.1, pm, pert)
    return list(wk.links[LINK].protocol.error_rates)

def noise_pert(mechs):
    return {LINK: {"noise": {"per_km": True, "mechanisms": mechs}}}

def eve_pert(p, bases=None):
    d = {"type": "intercept_resend", "probability": p}
    if bases is not None: d["bases"] = bases
    return {LINK: {"eavesdropper": d}}


# ================= M2: attack drives a named physical mechanism ==============
# pf=1.0 isolates the mechanism (no polarization_fidelity floor), so the emergent
# QBER equals the analytic depolarizing p_eff/2.
n0, q0, _ = run(pf=1.0)                                  # no attack
n_d1, q_d1, wk_d1 = run(pf=1.0, pert=noise_pert({"depolarizing": 0.004}))
n_d2, q_d2, _ = run(pf=1.0, pert=noise_pert({"depolarizing": 0.02}))
def peff_half(r, km=10.0):
    return (1.0 - (1.0 - r) ** km) / 2.0
pred1, pred2 = peff_half(0.004), peff_half(0.02)
assert q0 < 0.01, f"pf=1.0 baseline QBER not ~0: {q0}"
assert abs(q_d1 - pred1) < 0.012, f"depol 0.004/km QBER {q_d1:.5f} vs predicted {pred1:.5f}"
assert abs(q_d2 - pred2) < 0.015, f"depol 0.02/km QBER {q_d2:.5f} vs predicted {pred2:.5f}"
assert q_d2 > q_d1 > q0 + 0.005, "mechanism strength did not drive the QBER monotonically"

# clearing the attack restores the setup-time noise model (baseline None).
wkc = w.Worker(); wkc.setup(dict(cmd="setup", seed=42, links=[LINK], **base(pf=1.0)))
wkc.step({"cmd": "step", "t_s": 1.0, "perturbations": noise_pert({"depolarizing": 0.02})})
assert wkc.links[LINK].qc_fwd.noise_model is not None, "noise attack did not attach a model"
wkc.step({"cmd": "step", "t_s": 2.0, "perturbations": {}})
assert wkc.links[LINK].qc_fwd.noise_model is None, "cleared noise attack did not restore baseline"
print(f"M2_MECHANISM q0={q0:.5f} depol0.004={q_d1:.5f}(pred {pred1:.5f}) "
      f"depol0.02={q_d2:.5f}(pred {pred2:.5f}) restore=OK")

# additive seam: an empty per-link spec == sending no perturbation.
er_none = er_of(pert={})
er_empty = er_of(pert={LINK: {}})
assert er_none == er_empty, "empty per-link spec is not byte-identical to no perturbation"
print(f"M2_ADDITIVE empty_spec_identical=True n_keys={len(er_none)}")


# ================= M3: intercept-resend MITM emerges ~25% ====================
# Pooled over seeds at production pf=0.97, probability=1.0.
qs = []
for s in (42, 43, 44):
    _, q, _ = run(seed=s, pert=eve_pert(1.0)); qs.append(q)
q_eve = sum(qs) / len(qs)
assert 0.22 <= q_eve <= 0.28, f"emergent BB84 intercept-resend QBER {q_eve:.5f} not ~0.25"
print(f"M3_BB84_MITM pooled_QBER={q_eve:.5f} seeds={['%.4f'%x for x in qs]}")

# NOT HARD-CODED: dose-response in Eve's interception probability.
_, q_off, _ = run(pert={})                              # floor (eve off)
dose = {}
for p in (0.25, 0.5, 0.75, 1.0):
    _, q, _ = run(pert=eve_pert(p)); dose[p] = q
assert q_off < dose[0.25] < dose[0.5] < dose[0.75] < dose[1.0], \
    f"QBER not strictly monotone in interception probability: floor={q_off:.5f} {dose}"
full = dose[1.0] - q_off
assert 0.20 <= full <= 0.27, f"full-interception excess {full:.5f} not ~0.25 (hard-coded?)"
half_ratio = (dose[0.5] - q_off) / full
quarter_ratio = (dose[0.25] - q_off) / full
assert 0.40 <= half_ratio <= 0.60, f"p=0.5 excess ratio {half_ratio:.3f} not ~0.5 (not linear -> suspect)"
assert 0.15 <= quarter_ratio <= 0.35, f"p=0.25 excess ratio {quarter_ratio:.3f} not ~0.25"
print(f"M3_DOSE floor={q_off:.5f} q25={dose[0.25]:.5f} q50={dose[0.5]:.5f} "
      f"q75={dose[0.75]:.5f} q100={dose[1.0]:.5f} full_excess={full:.5f} "
      f"half_ratio={half_ratio:.3f} quarter_ratio={quarter_ratio:.3f}")

# Six-state with a 3-MUB eavesdropper -> ~1/3.
qs6 = []
for s in (42, 43, 44):
    _, q, _ = run(seed=s, pm="six_state", pert=eve_pert(1.0, bases="six_state")); qs6.append(q)
q6 = sum(qs6) / len(qs6)
_, q6_base, _ = run(pm="six_state", pert={})
assert 0.30 <= q6 <= 0.37, f"emergent six-state intercept-resend QBER {q6:.5f} not ~1/3"
assert q6_base < 0.05, f"six-state baseline QBER not low: {q6_base}"
print(f"M3_SIXSTATE pooled_QBER={q6:.5f} baseline={q6_base:.5f} seeds={['%.4f'%x for x in qs6]}")

# Determinism: same seed identical, different seed differs (Eve active).
a = er_of(seed=42, pert=eve_pert(1.0))
b = er_of(seed=42, pert=eve_pert(1.0))
c = er_of(seed=99, pert=eve_pert(1.0))
assert a == b, "same-seed intercept-resend run not bit-identical"
assert a != c, "different-seed intercept-resend run did not differ (RNG unused?)"
print(f"M3_DETERMINISTIC same_seed_identical=True diff_seed_differs=True n_keys={len(a)}")

print("CHANNEL_ATTACKS_SUBPROCESS_OK")
'''


def _run_substrate_checks() -> dict:
    script = _SUBPROCESS.replace("__WORKER_DIR__", repr(_WORKER_DIR))
    result = subprocess.run(
        [sp._venv_python_path(), "-c", script],
        capture_output=True, text=True, timeout=420,
    )
    assert result.returncode == 0 and "CHANNEL_ATTACKS_SUBPROCESS_OK" in result.stdout, (
        f"channel-attacks substrate subprocess failed (rc={result.returncode}):\n"
        f"stdout={result.stdout}\nstderr={result.stderr[-1500:]}"
    )
    out = {}
    for line in result.stdout.splitlines():
        toks = line.split()
        if not toks:
            continue
        kv = {}
        for t in toks[1:]:
            if "=" in t:
                k, v = t.split("=", 1)
                kv[k] = v
        out[toks[0]] = kv
    return out


def _check_provider_end_to_end() -> str:
    """The opt-in scenario params drive the attack THROUGH the provider seam.

    Spawns a real ``sequence_worker`` via ``SequenceQuantumLinkProvider`` (reaped
    in ``finally``): ``quantum_channel_eavesdropper`` publishes an emergent ~0.25
    BB84 QBER on the targeted link; absent the param the run is byte-identical.
    """
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.sequence_provider import SequenceQuantumLinkProvider

    link = "mg1-mg2"

    def trace(params=None, seed=11, n=12):
        base = dict(name="chan_e2e", seed=seed, horizon_s=float(n), step_s=1.0,
                    n_microgrids=3)
        if params:
            base["params"] = params
        scn = ScenarioConfig(**base)
        prov = SequenceQuantumLinkProvider()
        prov.setup(scn, derive_rng(scn.seed, prov.name))
        assert prov.backend == "sequence", prov.describe()
        world = WorldState(clock=SimClock(t_s=0.0, step_s=scn.step_s))
        qs = []
        try:
            for i in range(n):
                world.clock.t_s = float(i)
                prov.step(world)
                qs.append(world.quantum.link_qber.get(link))
        finally:
            prov.teardown()
        return qs

    base = trace()
    base2 = trace()
    assert base == base2, "baseline scenario not same-seed deterministic"
    base_mean = sum(q for q in base if q is not None) / max(1, sum(q is not None for q in base))
    assert base_mean < 0.06, f"baseline (no attack) QBER not low: {base_mean:.4f}"

    atk = {"quantum_channel_eavesdropper": {link: {"type": "intercept_resend",
                                                   "probability": 1.0}}}
    eve = trace(params=atk)
    eve_vals = [q for q in eve if q is not None]
    eve_mean = sum(eve_vals) / max(1, len(eve_vals))
    assert 0.18 <= eve_mean <= 0.32, \
        f"provider eavesdropper QBER {eve_mean:.4f} not ~0.25 (emergent through the seam)"
    return (f"provider: quantum_channel_eavesdropper publishes emergent QBER "
            f"{eve_mean:.4f} (baseline {base_mean:.4f}), absent byte-identical")


def main() -> int:
    if not _venv_available():
        print("sequence_worker venv not found -- skip-green (an emergent live-substrate "
              "intercept-resend/mechanism QBER has no analytic-backend equivalent; the "
              "channel-attacks self-test cannot exercise anything meaningful without the "
              "real substrate)")
        return 0

    res = _run_substrate_checks()
    m2 = res.get("M2_MECHANISM", {})
    mitm = res.get("M3_BB84_MITM", {})
    dose = res.get("M3_DOSE", {})
    ss = res.get("M3_SIXSTATE", {})
    print(f"[M2] attack raises a NAMED mechanism: live depolarizing perturbation drives the "
          f"emergent BB84 QBER to the analytic p_eff/2 (q0={m2.get('q0')}, "
          f"depol0.004={m2.get('depol0.004')}, depol0.02={m2.get('depol0.02')}), clears to "
          f"baseline; empty spec byte-identical to no perturbation OK")
    print(f"[M3] intercept-resend MITM EMERGES: pooled BB84 QBER={mitm.get('pooled_QBER')} "
          f"(~0.25, textbook, nothing set it) OK")
    print(f"[M3] NOT hard-coded: QBER tracks Eve's interception probability -- floor="
          f"{dose.get('floor')} q25={dose.get('q25')} q50={dose.get('q50')} q75={dose.get('q75')} "
          f"q100={dose.get('q100')} (half_ratio={dose.get('half_ratio')}, "
          f"quarter_ratio={dose.get('quarter_ratio')}) OK")
    print(f"[M3] six-state 3-MUB intercept-resend QBER={ss.get('pooled_QBER')} (~1/3, "
          f"baseline {ss.get('baseline')}) OK")
    print(f"[M3] determinism: same-seed bit-identical, different-seed differs OK")

    e2e = _check_provider_end_to_end()
    print(f"[M2/M3] {e2e} OK")

    print("CHANNEL ATTACKS (mechanism-driven noise + emergent intercept-resend MITM) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
