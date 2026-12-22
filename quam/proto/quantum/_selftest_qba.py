"""Self-test for Q-BA (QDS-authenticated detectable Byzantine agreement),
wired into the real threat/defense provider chain (Q-BA).

Proves the Q-BA acceptance criteria
against the REAL attack machinery for the reject direction
(``InsiderThreatAttack`` via ``quam.threats.provider.AnalyticThreatProvider``,
mirroring ``quam/proto/quantum/_selftest_qss.py``'s exact scenario-construction
pattern) and direct :class:`~quam.proto.quantum.qba.QBAAuthorizer` calls for
the commit/abort-structural-exclusion directions — there is no existing
legitimate multi-party consensus MESSAGE flow to run "for real" (confirmed by
a search of the codebase), so
inventing one is out of scope, mirroring QSS's own disclosed precedent
exactly.

**Disclosure (read before interpreting Checks 2-3):** the reject direction
(Check 1) is a genuine SCENARIO-LEVEL proof — a real, unmodified
``InsiderThreatAttack`` is rejected by a real gate sitting in the real
message/intent pipeline, because it never obtains (or attempts to obtain) a
committed Q-BA agreement. The commit / structural-exclusion directions
(Checks 2-3) are verified at the UNIT level: no production code path in this
codebase currently drives a legitimate multi-party Q-BA round (confirmed by
direct read of ``quam.scenarios.runner.ByzantineAgreementProvider`` — its
``step()`` only refills key pools and republishes already-resolved decisions;
nothing calls ``propose()``/``resolve()`` for it). Concretely: with
``byzantine_agreement``/``byzantine_agreement_threshold`` armed in a REAL
scenario today, EVERY catastrophic intent is rejected, legitimate or not.

Checks:
  1. Real ``InsiderThreatAttack`` (forced_shed_frac=0.75, n=4,
     coordination="consensus" — exactly the classical 3f+1 threshold for
     f=1): ADMITTED (causes real EENS harm) without Q-BA -> REJECTED (EENS
     restored to baseline) once ``byzantine_agreement``/
     ``byzantine_agreement_threshold`` are set. The attack machinery never
     attaches Q-BA agreement data (it has no notion of Q-BA), so this is a
     genuine, unmodified, SCENARIO-LEVEL real-attack rejection.
  2. Structural exclusion (UNIT-LEVEL, mirroring QSS's
     ``_check_genuine_cosigned_admitted``): an honest single-Bob proposal
     COMMITS; a two-faced proposer (signs D to one peer, D'!=D to another)
     ABORTS to the default, never committing either forged value; a
     relay-tampered (bit-flipped) forwarded copy fails QDS verification and
     is discarded (does not, by itself, cause an otherwise-consistent
     request to abort).
  3. n=3 boundary (f=1, n=3=2f+1 — the classically-impossible case the
     quantum bound solves): the detectable-BA guarantee (commit-correct or
     abort-to-default, never a wrong commit) holds at the exact threshold.
     Also demonstrates the disclosed chain-adjacency structural limitation:
     mg0/mg{n-1} (chain endpoints) can NEVER produce a successful QDS
     signature to any destination — the binding cause
      is sign()'s pairwise-QKD-link adjacency requirement, NOT
     charlie_for returning None (an endpoint->non-adjacent peer HAS a valid
     Charlie yet still fails, for want of a pairwise key) — only the interior
     MGCC (mg1 at n=3) signing to an immediate neighbour can propose.
  4. Determinism + no ground-truth peeking + baseline byte-identity.

Run:  python3 -m quam.proto.quantum._selftest_qba
"""
from __future__ import annotations

import inspect
import random


def _check_real_attack_rejected(base_eens: float) -> None:
    from quam.scenarios.runner import run_scenario

    def run(with_qba: bool) -> float:
        params = {
            "coordination": "consensus",
            "attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
            "defense": "none",
            "insider": {
                "controller": "mg0", "victim": "mg1",
                "subtle_shed_min": 0.75, "subtle_shed_max": 0.75, "rate_per_s": 0.0,
            },
        }
        if with_qba:
            params["byzantine_agreement"] = {"f": 1}
            params["byzantine_agreement_threshold"] = {"forced_shed_frac_min": 0.5}
        s = run_scenario({"name": f"qba_reject_{with_qba}", "n_microgrids": 4, "params": params})
        return s["eens_kwh"]

    e_no_qba = run(with_qba=False)
    assert e_no_qba > base_eens + 1e-6, (
        f"insider catastrophic shed caused no EENS without Q-BA: {e_no_qba} vs base {base_eens}"
    )

    e_qba = run(with_qba=True)
    assert abs(e_qba - base_eens) < 1e-6, (
        f"Q-BA-rejected insider command still moved EENS: {e_qba} vs base {base_eens}"
    )
    print(f"[1] real InsiderThreatAttack (n=4, coordination=consensus, the classical 3f+1 "
          f"threshold for f=1): no-Q-BA ADMITTED (eens={e_no_qba:.3f}) -> WITH Q-BA REJECTED "
          f"(eens={e_qba:.3f}==base) OK")


def _check_structural_exclusion() -> None:
    """UNIT-LEVEL (disclosed above): drives QBAAuthorizer's real propose/
    resolve machinery directly (no organic scenario flow triggers it yet).
    """
    from quam.proto.quantum.qba import QBAAuthorizer

    def fresh_authorizer(n: int = 4, f: int = 1, seed: int = 7) -> QBAAuthorizer:
        a = QBAAuthorizer(n_microgrids=n, f=f)
        a.setup_keys(random.Random(seed))
        a.refill({f"mg{i}-mg{i + 1}": 1e6 for i in range(n - 1)}, dt_s=1.0)
        return a

    # (a) Honest proposer (mg1, an interior node with 2 real neighbours):
    # signs the SAME decision to both its neighbours -> COMMITS the agreed value.
    a = fresh_authorizer()
    d_honest = {"forced_shed_frac": 0.6, "target_mg": "mg1", "harm_duration_s": 45}
    ok1 = a.propose("req_honest", "mg1", "mg0", d_honest)
    ok2 = a.propose("req_honest", "mg1", "mg2", d_honest)
    assert ok1 and ok2, "interior proposer mg1 must succeed signing to both real neighbours"
    committed, value = a.resolve("req_honest", default_decision={"forced_shed_frac": 0.0})
    assert committed is True and value == d_honest, (
        f"all-consistent honest proposal must COMMIT the agreed value, got ({committed}, {value})"
    )

    # (b) Two-faced proposer: mg1 signs D to mg0 but D'!=D to mg2 -- both
    # signatures are individually GENUINE (mg1 really did sign each), but
    # they disagree -> must ABORT to the safe default, never commit either.
    b = fresh_authorizer()
    d_prime = {"forced_shed_frac": 0.95, "target_mg": "mg1", "harm_duration_s": 45}
    b.propose("req_two_faced", "mg1", "mg0", d_honest)
    b.propose("req_two_faced", "mg1", "mg2", d_prime)
    committed_b, value_b = b.resolve("req_two_faced", default_decision={"forced_shed_frac": 0.0})
    assert committed_b is False and value_b == {"forced_shed_frac": 0.0}, (
        f"two-faced proposer (disagreeing genuine signatures) must ABORT to default, "
        f"got ({committed_b}, {value_b})"
    )

    # (c) Relay-tampered copy: a genuine bundle, bit-flipped before being
    # (re-)submitted as a "relayed" copy -> fails QDS verification and is
    # discarded; the ONE still-genuine copy still resolves correctly (proves
    # the tampered copy did not silently poison or block the request).
    c = fresh_authorizer()
    c.propose("req_tampered", "mg1", "mg0", d_honest)
    genuine_bundle = c._requests["req_tampered"][0]["bundle"]
    tampered = dict(genuine_bundle)
    first_ch = tampered["sig"][0]
    tampered["sig"] = ("1" if first_ch == "0" else "0") + tampered["sig"][1:]
    c.submit_relayed("req_tampered", "mg1", "mg2", d_honest, tampered)
    committed_c, value_c = c.resolve("req_tampered", default_decision={"forced_shed_frac": 0.0})
    assert committed_c is True and value_c == d_honest, (
        f"one genuine + one bit-flipped-tampered copy: the tampered copy must be discarded "
        f"(fail verification), leaving the genuine copy to COMMIT, got ({committed_c}, {value_c})"
    )
    print("[2] structural exclusion (UNIT-LEVEL): honest single-decision proposal COMMITS; "
          "two-faced proposer (two genuinely-signed but disagreeing copies) ABORTS to the safe "
          "default (never commits either forged value); a bit-flipped relayed copy fails QDS "
          "verification and is discarded (does not poison an otherwise-consistent request) OK")


def _check_n3_boundary_and_endpoint_limitation() -> None:
    from quam.proto.quantum.qba import QBAAuthorizer
    from quam.quantum.primitives.qba_math import fault_tolerance_ok

    assert fault_tolerance_ok(n=3, f=1) is True, "n=3,f=1 is exactly the quantum n>=2f+1 bound"

    a = QBAAuthorizer(n_microgrids=3, f=1)
    a.setup_keys(random.Random(11))
    a.refill({"mg0-mg1": 1e6, "mg1-mg2": 1e6}, dt_s=1.0)
    assert a.fault_tolerance_ok is True

    # Only the interior node (mg1) can propose; both endpoints (mg0, mg2)
    # structurally cannot -- this is the disclosed chain-ADJACENCY limitation
    # (qba.py's own module docstring). The BINDING cause
    # is sign()'s pairwise-QKD-link adjacency requirement, NOT
    # charlie_for returning None: an endpoint signing to its SOLE neighbour
    # fails via no-distinct-charlie, but signing to a NON-adjacent peer (which
    # DOES have a valid charlie) still fails via missing pairwise key. Both
    # sub-cases asserted below so the true mechanism is documented, not just
    # the conclusion.
    from quam.proto.quantum.qds import charlie_for

    d = {"forced_shed_frac": 0.6, "target_mg": "mg1", "harm_duration_s": 45}
    # (a) endpoint -> its sole neighbour: charlie_for is None (no distinct 3rd party).
    assert charlie_for("mg0", "mg1", 3) is None, "endpoint's sole-neighbour Bob should have no Charlie"
    assert a.propose("req_endpoint0", "mg0", "mg1", d) is False, "chain endpoint mg0 must fail to propose"
    assert a.propose("req_endpoint2", "mg2", "mg1", d) is False, "chain endpoint mg2 must fail to propose"
    # (b) endpoint -> NON-adjacent peer: charlie_for DOES return a valid 3rd
    # party (mg1), yet propose() still fails -- proving the binding cause is the
    # missing pairwise QKD key on the non-chain mg0-mg2 link, per finding #1.
    assert charlie_for("mg0", "mg2", 3) == "mg1", "non-adjacent Bob SHOULD have a valid Charlie (finding #1)"
    _key_denials_before = a.verifier.stats["signatures_denied_insufficient_key"]
    assert a.propose("req_endpoint0b", "mg0", "mg2", d) is False, (
        "endpoint mg0 -> non-adjacent mg2 has a valid Charlie but must still fail (no pairwise QKD link)"
    )
    assert a.verifier.stats["signatures_denied_insufficient_key"] == _key_denials_before + 1, (
        "the mg0->mg2 failure must be signatures_denied_insufficient_key, not no_charlie (finding #1)"
    )
    assert a.propose("req_interior", "mg1", "mg0", d) is True, "interior mg1 must succeed proposing"

    committed, value = a.resolve("req_interior", default_decision={"forced_shed_frac": 0.0})
    assert committed is True and value == d

    # An endpoint's failed propose() records nothing -> resolving that
    # request_id finds zero verified copies -> ABORTS (never a wrong commit).
    committed0, value0 = a.resolve("req_endpoint0", default_decision={"forced_shed_frac": 0.0})
    assert committed0 is False and value0 == {"forced_shed_frac": 0.0}, (
        "an endpoint's failed proposal must resolve to ABORT (zero verified copies), "
        f"got ({committed0}, {value0})"
    )
    print("[3] n=3 boundary (f=1, n=3=2f+1 -- the classically-impossible case the quantum "
          "bound solves): detectable-BA holds at the exact threshold; chain-endpoint MGCCs "
          "(mg0, mg2) structurally CANNOT propose -- BINDING cause is sign()'s pairwise-QKD-"
          "link adjacency (finding #1): endpoint->non-adjacent mg2 HAS a valid Charlie (mg1) "
          "yet fails at signatures_denied_insufficient_key -- only interior mg1 can propose OK")


def _check_determinism() -> None:
    from quam.proto.quantum.qba import QBAAuthorizer

    def _resolve(seed: int):
        a = QBAAuthorizer(n_microgrids=4, f=1)
        a.setup_keys(random.Random(seed))
        a.refill({f"mg{i}-mg{i + 1}": 1e6 for i in range(3)}, dt_s=1.0)
        d = {"forced_shed_frac": 0.6, "target_mg": "mg1"}
        a.propose("req", "mg1", "mg0", d)
        a.propose("req", "mg1", "mg2", d)
        return a.resolve("req", default_decision={"forced_shed_frac": 0.0})

    r1 = _resolve(99)
    r2 = _resolve(99)
    assert r1 == r2, f"same-seed runs not deterministic: {r1} vs {r2}"
    r3 = _resolve(100)
    assert r1[0] == r3[0] == True  # both commit (structurally deterministic regardless of key bytes)
    print("[4] determinism: identical seeds -> bit-identical commit/abort + value OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    """AST-based ``.<attr>`` access finder (mirrors ``_selftest_qss.py``'s
    helper — a substring search would false-positive on this module's own
    honest docstring prose discussing ``is_attack``/``attack_label`` by name).
    """
    import ast

    tree = ast.parse(src)
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in attr_names:
            hits.append(node.attr)
    return hits


def _check_no_ground_truth_peeking() -> None:
    from quam.proto.quantum import qba as qba_module

    src = inspect.getsource(qba_module)
    hits = _attribute_accesses(src, {"is_attack", "attack_label"})
    assert not hits, f"qba.py has REAL code-level attribute access(es) to {hits} (ground-truth peeking)"

    from quam.defenses.provider import PolicyDefenseProvider
    reduce_src = inspect.getsource(PolicyDefenseProvider._reduce_accepted_intent)
    branch_start = reduce_src.find("qba_gate is not None")
    assert branch_start != -1, "Q-BA branch not found in _reduce_accepted_intent"
    branch_end = reduce_src.find("self._admit_accepted_command", branch_start)
    branch = reduce_src[branch_start:branch_end]
    assert "is_attack" not in branch, f"Q-BA branch references is_attack:\n{branch}"
    assert "attack_label" not in branch, f"Q-BA branch references attack_label:\n{branch}"

    from quam.scenarios import runner as runner_module
    provider_src = inspect.getsource(runner_module.ByzantineAgreementProvider)
    hits2 = _attribute_accesses(provider_src, {"is_attack", "attack_label"})
    assert not hits2, f"ByzantineAgreementProvider has REAL attribute access(es) to {hits2}"

    print("[5] no ground truth peeking: qba.py, ByzantineAgreementProvider, and "
          "PolicyDefenseProvider's Q-BA branch have ZERO real attribute-access to "
          "is_attack/attack_label (AST-based, comments excluded) OK")


def _check_baseline_absent_param_unaffected() -> None:
    from quam.scenarios.runner import run_scenario

    a = run_scenario({"name": "qba_baseline_a", "n_microgrids": 4, "params": {"coordination": "consensus"}})
    b = run_scenario({
        "name": "qba_baseline_b", "n_microgrids": 4,
        "params": {"coordination": "consensus", "byzantine_agreement": None, "byzantine_agreement_threshold": None},
    })
    assert a["eens_kwh"] == b["eens_kwh"], "explicit None params differ from absent"
    print("[6] baseline: byzantine_agreement(_threshold) absent vs explicit None -> byte-identical OK")


def main() -> int:
    from quam.scenarios.runner import run_scenario

    base_eens = run_scenario({
        "name": "qba_selftest_base", "n_microgrids": 4, "params": {"coordination": "consensus"},
    })["eens_kwh"]

    _check_real_attack_rejected(base_eens)
    _check_structural_exclusion()
    _check_n3_boundary_and_endpoint_limitation()
    _check_determinism()
    _check_no_ground_truth_peeking()
    _check_baseline_absent_param_unaffected()

    print("QBA SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
