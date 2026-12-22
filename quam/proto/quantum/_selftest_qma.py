"""Self-test for QMA (QKD-authenticated measurement integrity) wired into the
real threat/power provider chain.

Proves the QMA acceptance criteria
against the REAL T1 attack machinery (``FDIThreatProvider`` via
``quam.scenarios.runner.build_providers``), not a synthetic stand-in — extends
the exact S3.T1 regression harness (``regression.py`` FDI-vs-WLS check) with a
third armed run.

**Scope disclosure (as loud as QSS/Q-BA/QSTT — see ``qma.py``'s module
docstring):** the closure this test demonstrates at scenario level is the
REJECT direction only — a raw untagged / forged FDI injection fails the MAC and
is rejected, so protective curtailment returns to baseline. The complementary
"a legitimately authenticated measurement is correctly ADMITTED" direction is
verified only at the unit/authorizer level (``QMAAuthorizer.tag``→``.authenticate``,
Test 2, and ``_selftest_qma_math.py``) — no production code path in this codebase
MAC-signs legitimate telemetry (the solver computes ``z_true`` internally,
unauthenticated), so a full ``run_scenario`` demonstration of the positive admit
path does not exist yet. This is the identical structural gap every prior
primitive carries.

Checks:
  1. T1 (real FDIThreatProvider ``hide`` mode): without QMA the stealthy a=Hc
     injection SUPPRESSES protective curtailment while χ² stays blind; WITH QMA
     the untagged forged measurement fails the MAC → rejected → curtailment
     RESTORED to the no-FDI baseline. The real gap QMA closes.
  2. Authorizer admit/reject (unit-level, the WC-MAC forgery boundary): a
     correctly-tagged measurement verifies → admitted; an untagged array, a
     tampered measurement, and a forged tag are all rejected.
  3. Key-starvation fail-closed: a cold (unrefilled) pool cannot tag and cannot
     authenticate — honest degradation under a KeyExhaustionAttack-raised QBER.
  4. No ground-truth peeking: AST-based check that ``qma.py`` / ``qma_math.py`` /
     ``QMAProvider`` never reference ``is_attack``/``attack_label``.
  5. Byte-identity when unarmed + determinism: absent ``params["qma"]`` (and
     arming QMA on a no-FDI scenario) leaves ``binding_curtail_kwh`` unchanged;
     identical configs reproduce it bit-for-bit.

Run:  python3 -m quam.proto.quantum._selftest_qma
"""
from __future__ import annotations

import inspect
import random


# --- the exact S3.T1 scenario (regression.py FDI-vs-WLS check) --------------
_T1 = {"feeder": "cigre_mv", "horizon_s": 20.0, "n_microgrids": 3,
       "coordination": "centralized",
       "params": {"power_backend": "solver", "head_line_limit_mw": 0.25,
                  "base_load_kw": 300.0, "ai_load_kw": 0.0, "import_cap_kw": 5000.0}}


def _run(name: str, fdi=None, qma=None) -> dict:
    from quam.scenarios.runner import run_scenario

    ov = dict(_T1)
    ov["name"] = name
    ov["params"] = dict(_T1["params"])
    if fdi is not None:
        ov["params"]["fdi"] = fdi
    if qma is not None:
        ov["params"]["qma"] = qma
    return run_scenario(ov)


def _es(s: dict, key: str, default: float = 0.0) -> float:
    return float(s.get("estimator_stats", {}).get(key, default))


def _check_t1_restored(c_no: float) -> None:
    hi = _run("qma_t1_fdi_hide", fdi={"mode": "hide"})
    qma = _run("qma_t1_fdi_hide_qma", fdi={"mode": "hide"}, qma=True)
    c_hi = _es(hi, "binding_curtail_kwh")
    c_qma = _es(qma, "binding_curtail_kwh")
    J_hi = _es(hi, "last_J", 1e9)
    thr = _es(hi, "se_chi2_threshold", 0.0)

    assert c_hi < c_no - 1e-6, (
        f"FDI-hide did not suppress curtailment (no harm to close): {c_hi} vs base {c_no}"
    )
    assert J_hi <= thr, (
        f"expected the chi2 detector to STAY BLIND to the a=Hc injection (that is the whole "
        f"point of T1); last_J={J_hi:.3e} > threshold={thr:.3f}"
    )
    assert abs(c_qma - c_no) < 1e-6, (
        f"QMA did NOT restore binding_curtail_kwh under the chi2-blind FDI-hide attack: "
        f"{c_qma} vs base {c_no}"
    )
    # Prove QMA did real work (not luck): the armed run rejected the untagged
    # injections it saw, and NOTHING legitimately tagged telemetry (admit-direction
    # disclosure). auth counts read only from QMA's own published stats.
    qs = dict(qma.get("qma_stats", {}) or {})
    assert int(qs.get("auth_failed_untagged", 0)) >= 1, (
        f"expected QMA to have rejected >=1 untagged FDI write, qma_stats={qs}"
    )
    assert int(qs.get("tags_issued", 0)) == 0 and int(qs.get("auth_ok", 0)) == 0, (
        f"unexpected legitimate tagging/admit in a shipped scenario (admit is unit-level only): {qs}"
    )
    print(f"[1] T1 (real FDIThreatProvider hide): no-QMA SUPPRESSES curtailment "
          f"({c_hi:.4f} < base {c_no:.4f}, chi2 blind last_J={J_hi:.2e}<=thr {thr:.2f}) -> "
          f"WITH QMA RESTORED ({c_qma:.4f} == base; rejected {qs.get('auth_failed_untagged')} "
          f"untagged writes) OK -- the real gap QMA closes")


def _authorizer_pair(seed: int = 7):
    """A sensor + operator sharing identical QKD key material (same-seed) and a
    funded pool (the honest 2-endpoint model)."""
    from quam.proto.quantum.qma import QMAAuthorizer

    def one():
        a = QMAAuthorizer()
        a.setup_keys(random.Random(seed))
        a.refill({"mg0-mg1": 100_000.0, "mg1-mg2": 100_000.0}, dt_s=1.0)
        return a

    return one(), one()


def _check_authorizer_admit_reject() -> None:
    import numpy as np

    sensor, operator = _authorizer_pair(seed=7)
    assert sensor._key_x == operator._key_x and sensor._otp_reservoir == operator._otp_reservoir, (
        "same-seed authorizers must share identical key material (2-endpoint QKD model)"
    )

    z = np.array([0.12, -0.34, 0.56, 1.01, -0.02])
    payload = sensor.tag(z)
    assert payload is not None, "funded sensor failed to tag"
    admitted = operator.authenticate(payload)
    assert admitted is not None and np.allclose(admitted, z), (
        f"valid authenticated measurement was NOT admitted: {admitted}"
    )

    # reject #1: a raw untagged array (exactly what FDIThreatProvider writes),
    # rejected WITHOUT drawing key (the real T1 attack never drains the pool).
    from quam.proto.quantum.qma import QMA_LINK
    lvl = operator.pools.level_bits(QMA_LINK)
    assert operator.authenticate(np.array([0.03, -0.05, 0.02])) is None
    assert operator.pools.level_bits(QMA_LINK) == lvl, "untagged reject drew key material"

    # reject #2: a tampered measurement (an FDI bias a!=0) with the original tag.
    tampered = dict(payload)
    ta = list(payload["a"]); ta[0] += 0.03; tampered["a"] = ta
    assert operator.authenticate(tampered) is None, "tampered measurement wrongly admitted"

    # reject #3: a forged (zeroed) tag.
    forged = dict(payload); forged["qma_tag"] = "00" * (int(payload["n_bits"]) // 8)
    assert operator.authenticate(forged) is None, "forged tag wrongly admitted"

    # sensor-side guard: a malformed (non-finite) measurement is refused WITHOUT
    # raising and WITHOUT wasting a fresh one-time pad (the tag() serialize guard).
    sensor2, _ = _authorizer_pair(seed=13)
    lvl2 = sensor2.pools.level_bits(QMA_LINK)
    assert sensor2.tag([0.0, float("nan"), 1.0]) is None, "malformed measurement was tagged"
    assert sensor2.pools.level_bits(QMA_LINK) == lvl2, "malformed tag wasted a pad"
    assert int(sensor2.stats["tags_denied_malformed"]) >= 1

    print("[2] authorizer admit/reject: valid tag ADMITTED; untagged array (no key drawn) + "
          "tampered measurement + forged tag all REJECTED; malformed measurement refused at "
          "tag() without wasting a pad OK (WC-MAC forgery boundary)")


def _check_fail_closed() -> None:
    import numpy as np
    from quam.proto.quantum.qma import QMAAuthorizer

    z = np.array([0.5, -0.5, 0.25])
    # Cold pool (never refilled) -> genuine key starvation.
    starved_sensor = QMAAuthorizer(); starved_sensor.setup_keys(random.Random(9))
    starved_operator = QMAAuthorizer(); starved_operator.setup_keys(random.Random(9))
    assert starved_sensor.tag(z) is None, "starved sensor should not be able to tag"

    # A validly-tagged payload (from a funded authorizer with identical key material)
    # still cannot be verified by a starved operator -> fail-closed reject.
    funded = QMAAuthorizer(); funded.setup_keys(random.Random(9))
    funded.refill({"mg0-mg1": 100_000.0}, dt_s=1.0)
    payload = funded.tag(z)
    assert payload is not None
    assert starved_operator.authenticate(payload) is None, "starved operator should fail-closed"
    assert int(starved_operator.stats["auth_failed_insufficient_key"]) >= 1
    print("[3] key-starvation fail-closed: cold pool -> sensor cannot tag AND operator rejects "
          "a valid tagged intake (honest KeyExhaustionAttack degradation) OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    """Real ``.<attr>`` attribute-access occurrences in ``src`` (AST-based) --
    mirrors ``_selftest_qds.py``/``_selftest_qstt.py``; a naive substring search
    false-positives on this module's own honest docstrings."""
    import ast

    tree = ast.parse(src)
    return [node.attr for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and node.attr in attr_names]


def _check_no_ground_truth_peeking() -> None:
    from quam.proto.quantum import qma as qma_module
    from quam.quantum.primitives import qma_math as qma_math_module
    from quam.scenarios.runner import QMAProvider

    for label, mod in (("qma.py", qma_module), ("qma_math.py", qma_math_module)):
        hits = _attribute_accesses(inspect.getsource(mod), {"is_attack", "attack_label"})
        assert not hits, f"{label} has REAL attribute access(es) to {hits} (ground-truth peeking)"
    hits2 = _attribute_accesses(inspect.getsource(QMAProvider), {"is_attack", "attack_label"})
    assert not hits2, f"QMAProvider has REAL attribute access(es) to {hits2}"

    print("[4] no ground-truth peeking: qma.py + qma_math.py + QMAProvider have ZERO real "
          "attribute-access to is_attack/attack_label (AST-based, docstrings excluded) OK")


def _check_baseline_and_determinism(c_no: float) -> None:
    # Arming QMA on a NO-FDI scenario changes nothing (MEASUREMENT_FDI never
    # present -> QMA pops nothing). 1e-9 tol, not exact: binding_curtail_kwh rides
    # pandapower's AC solve, which has genuine sub-1e-12 run-to-run float noise
    # (the SAME reason _selftest_qstt.py uses 1e-9 for its baseline check).
    armed_no_fdi = _run("qma_absent_check", qma=True)
    c_armed = _es(armed_no_fdi, "binding_curtail_kwh")
    assert abs(c_armed - c_no) < 1e-9, (
        f"arming params['qma'] on a no-FDI scenario should be ~byte-identical to baseline: "
        f"{c_armed} vs {c_no}"
    )
    # Determinism: two identical FDI-hide+QMA runs reproduce curtailment bit-for-bit.
    d1 = _run("qma_det", fdi={"mode": "hide"}, qma=True)
    d2 = _run("qma_det", fdi={"mode": "hide"}, qma=True)
    delta = abs(_es(d1, "binding_curtail_kwh") - _es(d2, "binding_curtail_kwh"))
    assert delta < 1e-9, f"QMA not deterministic across identical-config runs: delta={delta}"
    print("[5] baseline + determinism: arming QMA on a no-FDI scenario is byte-identical to "
          "baseline (1e-9 solver-noise tol); identical FDI+QMA configs reproduce curtail OK")


def main() -> int:
    base = _run("qma_base")
    c_no = _es(base, "binding_curtail_kwh")
    assert c_no > 0.0, (
        f"expected a REAL binding overload worth hiding at baseline (S3.T1 scenario sizing), "
        f"got {c_no} -- test harness misconfigured"
    )

    _check_t1_restored(c_no)
    _check_authorizer_admit_reject()
    _check_fail_closed()
    _check_no_ground_truth_peeking()
    _check_baseline_and_determinism(c_no)

    print("QMA SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
