"""Self-test for the packaging / public-API layer.

The facade (:mod:`quam.api`), the catalog (:mod:`quam.catalog`), the extension
registry (:mod:`quam.registry`) and the micro-experiment lab (:mod:`quam.lab`) are
ADDITIVE: they compose the same ``overrides`` dict the simulator has always taken
and call the same ``run_scenario``. This self-test is what makes that claim
checkable rather than asserted.

Checks
------
1. **Equivalence.** For representative scenarios, ``Scenario`` round-trips the
   overrides dict exactly and its ``run()`` returns a summary identical to
   ``run_scenario(d)`` — the facade adds no behaviour.
2. **Builders really arm.** Every catalog entry's ``build()`` output is detected as
   armed by the same rule the provider's own ``setup()`` uses, and a curated subset
   is run end-to-end and must populate its ledger (an empty block would be inert).
3. **The validator catches the silent traps.** Estimator components without the
   solver backend are ERRORS (they disable themselves quietly); ns-3-preferring
   attacks on the layered backend are WARNINGS (they run, with less fidelity);
   mutually exclusive attacks are rejected.
4. **CHAIN_SLOTS stays in sync** with the provider chain it names.
5. **Extensions splice correctly** and a read-only user provider leaves every
   metric identical.
6. **Registry guards** built-ins against silent shadowing.
7. **Custom QKD protocols** resolve end-to-end and change the key rate, while the
   built-in protocols stay byte-identical.
8. **``import quam`` stays cheap** (lazy) — a tool nobody can import quickly is a
   tool people vendor by copy-paste instead.

Run: ``python3 -m quam._selftest_api``
"""
from __future__ import annotations

import math
import subprocess
import sys
from typing import Any, Dict, List


def _norm(obj: Any) -> Any:
    """NaN-normalising deep compare helper (``nan != nan`` would give false diffs)."""
    if isinstance(obj, float):
        return "NaN" if math.isnan(obj) else obj
    if isinstance(obj, dict):
        return {k: _norm(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_norm(x) for x in obj]
    return obj


# Representative scenarios spanning the layers the facade must not perturb.
_EQUIV_CASES: List[Dict[str, Any]] = [
    {"name": "p-baseline", "horizon_s": 30.0, "n_microgrids": 3},
    {"name": "p-attack", "horizon_s": 30.0, "n_microgrids": 3,
     "params": {"attacks": ["insider"], "command_signing": "qds"}},
    {"name": "p-ns3", "horizon_s": 30.0, "n_microgrids": 3,
     "params": {"comms_backend": "ns3",
                "industroyer": {"enabled": True, "mode": "iec104"}}},
    {"name": "p-quantum", "horizon_s": 30.0, "n_microgrids": 3,
     "params": {"qkd_protocol": "six_state", "quantum_link_distance_km": 25.0}},
]

# Components run end-to-end (analytic path, short horizon) to prove the catalog's
# emitted block actually reaches the provider and makes it do something.
_LEDGER_CASES = [
    ("attack", "industroyer", {}, {"comms_backend": "ns3"}, "industroyer"),
    ("attack", "protocol_flood", {}, {"comms_backend": "ns3"}, "protocol_flood"),
    ("attack", "maroochy", {"mode": "jam"}, {"comms_backend": "ns3"}, "maroochy"),
    ("attack", "madiot", {}, {"dynamics": {}}, "madiot"),
    ("attack", "aurora", {}, {"dynamics": {}}, "aurora"),
    ("attack", "quantum_channel_attack", {}, {}, "quantum_channel"),
    ("defense", "pqc", {}, {}, "pqc"),
    ("attack", "hndl", {}, {"pqc": True}, "hndl"),
    ("defense", "sis", {}, {"dynamics": {}}, "sis"),
    ("attack", "triton", {}, {"dynamics": {}, "sis": {}}, "triton"),
]


def main() -> int:  # noqa: C901 - a checklist reads better flat
    import quam
    from quam import catalog, lab, registry
    from quam.api import Scenario
    from quam.catalog import ComponentSpec, Option
    from quam.scenarios.runner import CHAIN_SLOTS, build_providers, run_scenario

    registry.reset()
    failures: List[str] = []

    def ok(label: str, condition: bool, detail: str = "") -> None:
        """``detail`` explains the FAILURE, so it is only printed when one happens."""
        if condition:
            print(f"[{label}] OK")
        else:
            failures.append(f"{label}: {detail or 'failed'}")
            print(f"[{label}] FAIL — {detail}")

    # -- 1. the facade adds no behaviour ------------------------------------
    for case in _EQUIV_CASES:
        scenario = Scenario.from_dict(case)
        ok(f"1.roundtrip:{case['name']}", scenario.to_dict() == case,
           f"{scenario.to_dict()} != {case}")
        direct = run_scenario(case)
        viaapi = dict(scenario.run(validate=False))  # raw summary, NaN kept
        ok(f"1.identical:{case['name']}", _norm(direct) == _norm(viaapi),
           "facade summary differs from run_scenario")

    # the fluent builder reaches the same dict as the hand-written one
    built = (Scenario(name="p-ns3", horizon_s=30.0, n_microgrids=3)
             .with_comms("ns3").with_attack("industroyer", mode="iec104"))
    ok("1.builder_equals_dict", built.to_dict() == _EQUIV_CASES[2],
       f"{built.to_dict()}")

    # -- 2. every catalog builder produces a block the provider treats as armed
    for kind, store in (("attack", registry.attacks()), ("defense", registry.defenses())):
        for name, spec in sorted(store.items()):
            if name == "none":
                continue
            params = spec.build()
            armed = catalog.armed_components(params)
            ok(f"2.arms:{kind}:{name}", name in armed,
               f"build() -> {params} is not detected as armed")

    for kind, name, opts, extra, ledger in _LEDGER_CASES:
        spec = registry.get_attack(name) if kind == "attack" else registry.get_defense(name)
        params = dict(extra)
        params.update(spec.build(**opts))
        summary = run_scenario({"name": f"p-{name}", "horizon_s": 40.0,
                                "n_microgrids": 3, "params": params})
        stats = summary.get(f"{ledger}_stats") or {}
        ok(f"2.ledger:{name}", bool(stats),
           f"{ledger}_stats empty — the emitted block did not reach the provider")

    # -- 3. the validator catches what a green run would hide ----------------
    inert = Scenario(name="v1").with_attack("fdi")
    errs = [i for i in inert.validate() if i.level == "error"]
    ok("3.solver_required", len(errs) == 1 and errs[0].component == "fdi",
       f"expected 1 fdi error, got {[str(e) for e in inert.validate()]}")

    fixed = inert.with_power("solver")
    ok("3.solver_satisfied", not [i for i in fixed.validate() if i.level == "error"],
       f"{[str(i) for i in fixed.validate()]}")

    clash = Scenario(name="v2").with_power("solver").with_attack("fdi").with_attack("gps_spoof")
    ok("3.conflict", any(i.level == "error" and "cannot be armed together" in i.message
                         for i in clash.validate()),
       f"{[str(i) for i in clash.validate()]}")

    soft = Scenario(name="v3").with_attack("industroyer")
    levels = {i.level for i in soft.validate()}
    ok("3.soft_requirement", levels == {"warning"},
       f"industroyer on the layered backend should warn, not error; got {levels}")

    ok("3.clean", not Scenario(name="v4").with_defense("qds").validate(),
       "a well-formed scenario should have no issues")

    # -- 4. chain slots in sync ---------------------------------------------
    chain = build_providers()
    ok("4.slots_len", len(chain) == len(CHAIN_SLOTS),
       f"{len(CHAIN_SLOTS)} slots vs {len(chain)} providers")
    ok("4.slots_unique", len(set(CHAIN_SLOTS)) == len(CHAIN_SLOTS), "duplicate slot names")
    expected = {"quantum": "AnalyticQuantumLinkProvider", "comms": "LayeredCommsProvider",
                "policy_defense": "PolicyDefenseProvider", "sis": "SafetyInstrumentedSystemProvider",
                "power": "AnalyticPowerProvider"}
    by_slot = dict(zip(CHAIN_SLOTS, chain))
    ok("4.slots_map", all(type(by_slot[s]).__name__ == c for s, c in expected.items()),
       f"{[(s, type(by_slot[s]).__name__) for s in expected]}")

    # -- 5. extensions ------------------------------------------------------
    from quam.core.interfaces import Provider

    class _Probe(Provider):
        name = "selftest_probe"

        def __init__(self) -> None:
            self.ticks = 0

        def setup(self, scenario, rng) -> None:
            self.ticks = 0

        def step(self, world) -> None:
            self.ticks += 1

    probe = _Probe()
    base_case = {"name": "p-ext", "horizon_s": 30.0, "n_microgrids": 3}
    baseline = run_scenario(base_case)
    extended = Scenario.from_dict(base_case).with_provider(probe, before="power").run()
    ok("5.extension_runs", probe.ticks == 30, f"probe stepped {probe.ticks} times, expected 30")
    ok("5.extension_inert", _norm(dict(extended)) == _norm(baseline),
       "a read-only user provider changed the metrics")

    spliced = build_providers(extensions=[(_Probe(), "comms", "after")])
    ok("5.splice_position", type(spliced[CHAIN_SLOTS.index("comms") + 1]).__name__ == "_Probe",
       "provider was not spliced directly after comms")
    try:
        build_providers(extensions=[(_Probe(), "no_such_slot", "after")])
        ok("5.bad_anchor", False, "an unknown anchor should raise, not silently append")
    except KeyError:
        ok("5.bad_anchor", True, "unknown anchor rejected")

    # -- 6. registry guards -------------------------------------------------
    try:
        registry.register_attack(ComponentSpec(name="fdi", kind="attack", params_key="fdi",
                                               summary="shadow"))
        ok("6.no_shadow", False, "shadowing a built-in should raise")
    except ValueError:
        ok("6.no_shadow", True, "built-in protected")

    registry.register_attack(ComponentSpec(
        name="selftest_attack", kind="attack", params_key="selftest_attack",
        summary="registry self-test", options=(Option("rate", 1.0, "msgs/s"),)))
    ok("6.register", registry.get_attack("selftest_attack").build(rate=2.0)
       == {"selftest_attack": {"enabled": True, "rate": 2.0}}, "custom attack build() wrong")
    ok("6.in_scenario",
       Scenario().with_attack("selftest_attack", rate=2.0).params
       == {"selftest_attack": {"enabled": True, "rate": 2.0}}, "custom attack not usable")

    # -- 7. custom QKD protocol --------------------------------------------
    from quam.quantum.qkd_protocols import ProtocolSpec

    builtin_before = {p: lab.secret_fraction(p, 0.03) for p in
                      ("bb84", "six_state", "b92", "e91", "sarg04", "cow")}
    registry.register_qkd_protocol(ProtocolSpec(
        "selftest_qkd", "Self-test QKD", 0.08, 0.20, "self-test", True, "standard", "n/a"))
    ok("7.custom_resolves", "selftest_qkd" in lab.protocols(), "custom protocol missing from table")
    custom_run = run_scenario({"name": "p-qkd", "horizon_s": 30.0, "n_microgrids": 3,
                               "params": {"qkd_protocol": "selftest_qkd"}})
    bb84_run = run_scenario({"name": "p-qkd", "horizon_s": 30.0, "n_microgrids": 3,
                             "params": {"qkd_protocol": "bb84"}})
    ok("7.custom_end_to_end", custom_run["qkd_protocol"] == "selftest_qkd",
       f"run reported {custom_run['qkd_protocol']!r}")
    ok("7.custom_distinct",
       custom_run["mean_key_rate_bps"] < bb84_run["mean_key_rate_bps"],
       f"lower sifting (0.20 vs 0.50) must yield less key: "
       f"{custom_run['mean_key_rate_bps']:.1f} vs {bb84_run['mean_key_rate_bps']:.1f}")
    builtin_after = {p: lab.secret_fraction(p, 0.03) for p in builtin_before}
    ok("7.builtins_unchanged", builtin_before == builtin_after,
       "registering a custom protocol perturbed a built-in curve")

    registry.reset()
    ok("7.reset", "selftest_qkd" not in lab.protocols()
       and "selftest_attack" not in registry.attacks(), "reset() left registrations behind")

    # -- 8. import stays lazy ----------------------------------------------
    probe_src = ("import sys, quam; "
                 "print(sum(1 for m in sys.modules if m == 'quam' or m.startswith('quam.')))")
    out = subprocess.run([sys.executable, "-c", probe_src], capture_output=True, text=True)
    n_modules = int(out.stdout.strip() or "999")
    ok("8.lazy_import", n_modules <= 2,
       f"'import quam' pulled {n_modules} quam modules (should be ~1 via PEP 562)")

    print()
    if failures:
        print(f"API/PACKAGING SELFTEST FAILED ({len(failures)}):")
        for f in failures:
            print("  - " + f)
        return 1
    print("API/PACKAGING SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
