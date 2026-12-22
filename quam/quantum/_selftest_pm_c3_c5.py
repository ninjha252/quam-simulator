"""Standalone self-test for checks C3, C4, C5 -- the second
self-test of the pluggable protocols (the first, ``_selftest_pm_protocols``, covers C1/C2).

Two outcomes, both exit 0 (skip-green when the dedicated SeQUeNCe venv is
absent -- an executing QKD protocol has no analytic-backend equivalent, same
convention as ``_selftest_pm_protocols``). Exercises
this acceptance bar:

  * **venv present** ->
      C3 six-state EXECUTING (run in the venv so it can import ``sequence`` +
      ``pm_protocol``):
        1. LIVE: a six_state ``pm_link`` fills the key pool with REAL bits using
           the QuAM-owned ``MultiBasisBeamSplitter`` (3 bases incl. Y); absolute
           sifting yield ~1/3 (cited 0.3333; prototype 0.336) and measured QBER low
           (matched-basis keying).
        2. CONJUGATE-BASIS FIX IS REAL: the SAME run with the NAIVE
           (un-conjugated) Y basis collapses to ~34% QBER, and the conjugated
           basis is ~20+ points lower -- so the fix does real work, it is not a
           tuned constant. This is also the tripwire for a future SeQUeNCe that
           fixes the projector upstream.
        3. DETERMINISM: same seed -> bit-identical; different seed differs.
      C4 SARG04 EXECUTING (the generality test -- NO new hardware, only a new
      sift triple):
        4. LIVE: a sarg04 ``pm_link`` fills the pool; absolute sifting ~1/4
           (cited 0.25; prototype 0.258) and measured QBER ABOVE BB84's on identical
           hardware (matched-basis flips become wrong bits).
        5. DETERMINISM.
      C5 user-extension seam EXECUTING (the import escape hatch):
        6. LIVE: the ``examples/toy_qkd_protocol.py`` user protocol, resolved via
           ``{"kind":"import",...}`` and run on the substrate, fills the pool with
           REAL bits (sifting ~1/4, in-range QBER); same-seed deterministic,
           different-seed differs.
      C5 FAIL-LOUD safety (run in THIS process, spawning the real worker):
        7. A broken user import (missing module) makes the provider RAISE and NOT
           fall back to the analytic curve (prototype M4 -- the single highest-
           severity risk); a bad declarative name likewise raises; and a
           register_protocol-registered executable protocol selected BY NAME
           runs on the substrate (the reconciliation), publishing an in-range
           QBER through the UNCHANGED per-link wire response.
  * **venv absent** -> skip-green (prints the fallback message, returns 0).

Run:  python3 -m quam.quantum._selftest_pm_c3_c5
"""
from __future__ import annotations

import os
import subprocess

from quam.quantum import sequence_provider as sp

_WORKER_DIR = os.path.dirname(sp._worker_script_path())
_EXAMPLES_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "examples"))


def _venv_available() -> bool:
    return os.path.exists(sp._venv_python_path())


# --- The SeQUeNCe-substrate checks run INSIDE the venv interpreter (they import
# --- sequence.* + pm_protocol and drive worker.Worker in-process; no worker
# --- subprocess is spawned here).
_SUBPROCESS = r'''
import sys
sys.path.insert(0, __WORKER_DIR__)
sys.path.insert(0, __EXAMPLES_DIR__)
import math
import worker as w
import pm_protocol as pm

BASE = dict(distance_km={"mg1-mg2": 10.0}, attenuation_db_per_km=0.2,
            polarization_fidelity=0.97, frequency_hz=1000000.0, mean_photon_num=0.1,
            key_length_bits=256, step_s=1.0)


class Rec:
    def __init__(self): self.keys = []
    def pop(self, info=None, **kw): self.keys.append(info)


def run(seed, pm_def=None, n_ticks=8):
    wk = w.Worker()
    msg = dict(cmd="setup", seed=seed, links=["mg1-mg2"], **BASE)
    if pm_def is not None:
        msg["pm_links"] = ["mg1-mg2"]; msg["pm_protocols"] = {"mg1-mg2": pm_def}
    resp = wk.setup(msg); assert resp["ok"], resp
    ls = wk.links["mg1-mg2"]; rec = Rec(); ls.protocol.upper_protocols.append(rec)
    for i in range(n_ticks):
        wk.step({"cmd": "step", "t_s": float(i + 1), "perturbations": {}})
    return (list(ls.protocol.error_rates), list(ls.protocol.throughputs),
            list(rec.keys), resp.get("n_pm_links"))


def mean(xs):
    return sum(xs) / len(xs) if xs else float("nan")


DECL = lambda name: {"kind": "declarative", "name": name}

# ---- BB84 baseline (for sifting-ratio + QBER comparisons) ----
bb_er, _, _, _ = run(4242, DECL("bb84"))
n_bb = len(bb_er); q_bb = mean(bb_er)
assert n_bb > 100, f"BB84 baseline too few keys: {n_bb}"

# ---- (C3) six-state LIVE + conjugate-basis fix is real + determinism ----
ss_er, ss_tp, ss_k, ss_npm = run(4242, DECL("six_state"))
assert ss_npm == 1, f"six_state pm link not built: {ss_npm}"
assert len(ss_er) > 100, f"six_state too few keys: {len(ss_er)}"
abs_sift_ss = (len(ss_er) / n_bb) * 0.5
q_ss = mean(ss_er)
assert 0.28 <= abs_sift_ss <= 0.38, f"six_state abs sifting {abs_sift_ss:.4f} not near cited 1/3"
assert 0.0 <= q_ss < 0.10, f"six_state QBER {q_ss:.5f} out of plausible range"

# negative control: the NAIVE (un-conjugated) Y basis must collapse to ~1/3 QBER
_orig = pm.six_state_spec
def _naive_spec():
    s = _orig()
    r = math.sqrt(0.5)
    mbv = list(s.meas_basis_vectors)
    mbv[2] = ((complex(r), complex(0, r)), (complex(r), complex(0, -r)))  # TRUE Y (un-conjugated)
    s.meas_basis_vectors = mbv
    return s
pm.six_state_spec = _naive_spec
pm.PM_BUILTINS["six_state"] = _naive_spec
naive_er, _, _, _ = run(4242, DECL("six_state"), n_ticks=4)
q_naive = mean(naive_er)
pm.six_state_spec = _orig
pm.PM_BUILTINS["six_state"] = _orig
assert q_naive > 0.25, f"naive-Y control QBER {q_naive:.5f} not high (conj fix would be a no-op tripwire?)"
assert q_ss < q_naive - 0.20, f"conjugated QBER {q_ss:.5f} not >=0.20 below naive {q_naive:.5f}"

ss_er2, ss_tp2, ss_k2, _ = run(4242, DECL("six_state"))
assert (ss_er, ss_tp, ss_k) == (ss_er2, ss_tp2, ss_k2), "six_state not same-seed deterministic"
ss_erd, _, ss_kd, _ = run(7, DECL("six_state"), n_ticks=4)
assert ss_kd != ss_k, "six_state different-seed run did not differ"
print(f"C3_SIX_STATE n_ss={len(ss_er)} abs_sift={abs_sift_ss:.4f} q_ss={q_ss:.5f} "
      f"q_naive={q_naive:.5f} q_bb={q_bb:.5f}")

# ---- (C4) SARG04 LIVE + QBER above BB84 + determinism ----
sa_er, sa_tp, sa_k, sa_npm = run(4242, DECL("sarg04"))
assert sa_npm == 1, f"sarg04 pm link not built: {sa_npm}"
assert len(sa_er) > 100, f"sarg04 too few keys: {len(sa_er)}"
abs_sift_sa = (len(sa_er) / n_bb) * 0.5
q_sa = mean(sa_er)
assert 0.20 <= abs_sift_sa <= 0.30, f"sarg04 abs sifting {abs_sift_sa:.4f} not near cited 0.25"
assert q_sa > q_bb, f"sarg04 QBER {q_sa:.5f} not above BB84 {q_bb:.5f}"
assert q_sa < 0.10, f"sarg04 QBER {q_sa:.5f} out of plausible range"
sa_er2, sa_tp2, sa_k2, _ = run(4242, DECL("sarg04"))
assert (sa_er, sa_tp, sa_k) == (sa_er2, sa_tp2, sa_k2), "sarg04 not same-seed deterministic"
sa_erd, _, sa_kd, _ = run(7, DECL("sarg04"), n_ticks=4)
assert sa_kd != sa_k, "sarg04 different-seed run did not differ"
print(f"C4_SARG04 n_sa={len(sa_er)} abs_sift={abs_sift_sa:.4f} q_sa={q_sa:.5f} q_bb={q_bb:.5f}")

# ---- (C5) user-extension import seam: the examples toy protocol runs for real ----
IMP = {"kind": "import", "module": "toy_qkd_protocol", "attr": "build_spec",
       "sys_path": [__EXAMPLES_DIR__]}
t_er, t_tp, t_k, t_npm = run(4242, IMP)
assert t_npm == 1, f"toy import pm link not built: {t_npm}"
assert len(t_er) > 100, f"toy import too few keys: {len(t_er)}"
abs_sift_t = (len(t_er) / n_bb) * 0.5
q_t = mean(t_er)
assert 0.20 <= abs_sift_t <= 0.30, f"toy abs sifting {abs_sift_t:.4f} not near ~0.25"
assert 0.0 <= q_t < 0.10, f"toy QBER {q_t:.5f} out of plausible range"
assert isinstance(t_k[0], int) and t_k[0] > 0, "toy did not produce real integer key bits"
t_er2, t_tp2, t_k2, _ = run(4242, IMP)
assert (t_er, t_tp, t_k) == (t_er2, t_tp2, t_k2), "toy import not same-seed deterministic"
t_erd, _, t_kd, _ = run(7, IMP, n_ticks=4)
assert t_kd != t_k, "toy import different-seed run did not differ"
print(f"C5_IMPORT n_toy={len(t_er)} abs_sift={abs_sift_t:.4f} q_toy={q_t:.5f}")
print("PM_C3C5_SUBPROCESS_OK")
'''


def _run_substrate_checks() -> dict:
    script = (_SUBPROCESS
              .replace("__WORKER_DIR__", repr(_WORKER_DIR))
              .replace("__EXAMPLES_DIR__", repr(_EXAMPLES_DIR)))
    result = subprocess.run(
        [sp._venv_python_path(), "-c", script],
        capture_output=True, text=True, timeout=600,
    )
    assert result.returncode == 0 and "PM_C3C5_SUBPROCESS_OK" in result.stdout, (
        f"pm C3-C5 substrate subprocess failed (rc={result.returncode}):\n"
        f"stdout={result.stdout}\nstderr={result.stderr[-2000:]}"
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


def _check_fail_loud_and_reconcile() -> str:
    """C5 safety (main process, spawns the real worker): a failed user import /
    bad spec must FAIL LOUD (provider raises, NO analytic fallback); a registered
    executable protocol selected BY NAME runs on the substrate (reconciliation).
    """
    from quam.core import ScenarioConfig, SimClock, WorldState
    from quam.core.rng import derive_rng
    from quam.quantum.qkd_protocols import (
        ProtocolSpec, register_protocol, unregister_protocol, executable_definition)
    from quam.quantum.sequence_provider import SequenceQuantumLinkProvider

    def make(pm_proto):
        return ScenarioConfig(
            name="pm_c5", seed=11, horizon_s=6.0, step_s=1.0, n_microgrids=3,
            params={"quantum_pm_link": "mg1-mg2", "quantum_pm_protocol": pm_proto},
        )

    # (a) broken import -> RAISE, no fallback composed.
    broken = {"kind": "import", "module": "nonexistent_pm_module_zzz",
              "attr": "build_spec", "sys_path": []}
    prov = SequenceQuantumLinkProvider()
    raised = False
    try:
        prov.setup(make(broken), derive_rng(11, prov.name))
    except Exception:
        raised = True
    assert raised, "broken user import did NOT fail loud (silent fallback risk!)"
    assert prov._fallback is None, "broken import silently composed an analytic fallback"
    assert prov.backend != "sequence", "broken import left backend=sequence"

    # (b) bad declarative name -> RAISE, no fallback.
    prov2 = SequenceQuantumLinkProvider()
    raised2 = False
    try:
        prov2.setup(make("this_is_not_a_protocol_xyz"), derive_rng(11, prov2.name))
    except Exception:
        raised2 = True
    # NOTE: an unknown *name* wraps to {"kind":"declarative","name":...}; the
    # worker's build_spec rejects it -> setup handshake fails -> fail-loud.
    assert raised2, "bad declarative pm protocol name did NOT fail loud"
    assert prov2._fallback is None, "bad name silently composed an analytic fallback"

    # (c) reconciliation: register an executable protocol, select it BY NAME, run it.
    register_protocol(ProtocolSpec(
        key="pm_c5_toy", display="C5 toy", abort_qber=0.065, sifting_efficiency=0.25,
        family="prepare-measure", pns_robust=False, distance_class="loss-sensitive",
        citation="self-test",
        executable={"kind": "import", "module": "toy_qkd_protocol",
                    "attr": "build_spec", "sys_path": [_EXAMPLES_DIR]},
    ), override=True)
    assert executable_definition("pm_c5_toy") is not None, "executable payload not registered"
    try:
        prov3 = SequenceQuantumLinkProvider()
        prov3.setup(make("pm_c5_toy"), derive_rng(11, prov3.name))
        assert prov3.backend == "sequence", prov3.describe()
        assert prov3.describe()["pm_links"] == ["mg1-mg2"], prov3.describe()
        world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
        q_seen = []
        try:
            for i in range(8):
                world.clock.t_s = float(i)
                prov3.step(world)
                q_seen.append(world.quantum.link_qber["mg1-mg2"])
        finally:
            prov3.teardown()
        assert all(0.0 <= q <= 0.5 for q in q_seen), f"toy-by-name QBER out of range: {q_seen}"
    finally:
        unregister_protocol("pm_c5_toy")
    return ("C5 safety: broken import + bad name FAIL LOUD (no analytic fallback); "
            "register_protocol executable payload selected by name runs on substrate")


def main() -> int:
    if not _venv_available():
        print("sequence_worker venv not found -- skip-green (an executing QKD "
              "protocol has no analytic-backend equivalent; the C3-C5 pm-protocol "
              "self-test cannot exercise anything meaningful without the real "
              "substrate)")
        return 0

    res = _run_substrate_checks()
    ss = res.get("C3_SIX_STATE", {})
    sa = res.get("C4_SARG04", {})
    imp = res.get("C5_IMPORT", {})
    print(f"[C3] six-state EXECUTES LIVE on stock hardware + MultiBasisBeamSplitter: "
          f"{ss.get('n_ss')} real keys, abs sifting={ss.get('abs_sift')} (cited 0.3333), "
          f"measured QBER={ss.get('q_ss')} vs BB84 {ss.get('q_bb')} OK")
    print(f"[C3] conjugate-basis fix is REAL: naive-Y control QBER={ss.get('q_naive')} "
          f"collapses to {ss.get('q_ss')} conjugated (>=0.20 gap), determinism OK")
    print(f"[C4] SARG04 EXECUTES LIVE (generality test, no new hardware): "
          f"{sa.get('n_sa')} real keys, abs sifting={sa.get('abs_sift')} (cited 0.25), "
          f"measured QBER={sa.get('q_sa')} > BB84 {sa.get('q_bb')}, determinism OK")
    print(f"[C5] user-extension import seam EXECUTES LIVE: examples/toy_qkd_protocol "
          f"produced {imp.get('n_toy')} real keys, abs sifting={imp.get('abs_sift')}, "
          f"QBER={imp.get('q_toy')}, same-seed deterministic OK")

    safety = _check_fail_loud_and_reconcile()
    print(f"[C5] {safety} OK")

    print("PM PROTOCOLS C3-C5 (six-state + SARG04 + user extension) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
