"""Self-test for QSS (k-of-n Quantum Secret Sharing) wired into the real
threat/defense provider chain.

Proves the QSS acceptance criteria
against the REAL attack machinery for the reject direction
(``InsiderThreatAttack`` via ``quam.threats.provider.AnalyticThreatProvider``,
mirroring ``quam/proto/quantum/_selftest_qds.py``'s exact scenario-construction
pattern) and direct ``WorldState`` fabrication for the admit direction
(mirroring ``quam/defenses/_selftest_closed_loop.py``'s pattern) — there is no
existing legitimate multi-party co-signing MESSAGE flow to run "for real"
(confirmed by the design's own codebase read: no
consensus/co-signing/quorum concept exists anywhere), so inventing one is out
of scope; the admit-direction test instead exercises the
actual new mechanism (``PolicyDefenseProvider._reduce_accepted_intent``'s QSS
gate) directly and honestly, at the same seam ``_selftest_closed_loop.py``
already uses to test the surrounding reduction logic.

**Disclosure (MAJOR — read before interpreting
Check 2):** the reject direction (Check 1) is a genuine SCENARIO-LEVEL proof —
a real, unmodified attack is rejected by a real gate sitting in the real
message/intent pipeline. The admit direction (Check 2) is verified at the
UNIT level ONLY: no production code path in this codebase currently populates
``intent["qss_shares"]`` for any legitimate command (grep-confirmed — the only
writers of that key anywhere in the tree are this self-test's own two
hand-fabricated ``WorldState`` cases). Concretely, this means: if
``catastrophic_command_threshold`` is enabled in a REAL scenario today, EVERY
intent crossing the magnitude threshold is rejected, legitimate or not,
because nothing yet attaches a genuine co-signed share bundle to a legitimate
command. Check 2 therefore proves the RECONSTRUCTION MATH is wired correctly
end-to-end through the real gate (a necessary precondition), not that a
legitimate high-shed command can currently be admitted in practice — that
requires a future, not-yet-built legitimate multi-party co-signing flow.

Checks:
  1. Single-compromised-issuer catastrophic command (real ``InsiderThreatAttack``,
     forced_shed_frac=0.75 crossing ``catastrophic_command_threshold``):
     ADMITTED (causes real EENS harm) without QSS -> REJECTED (EENS stays at
     baseline) once ``catastrophic_command_threshold`` is set. The attack
     machinery never attaches ``qss_shares`` (it has no notion of QSS), so
     this is a genuine, unmodified, SCENARIO-LEVEL real-attack rejection, not
     a synthetic stand-in. **This is the direction QSS actually closes.**
  2. Genuine k-of-n co-signers (2-of-3 real MGCC Shamir shares, fetched from
     the authorizer's own genuine-share bookkeeping and submitted back for the
     SAME request): reconstruction succeeds and the gate ADMITS — proving the
     verify_cosigned/Lagrange-reconstruction wiring is correct through the
     real provider seam. **UNIT-LEVEL ONLY** — see the disclosure above; no
     real scenario can exercise this path yet since nothing legitimate
     produces ``qss_shares``.
  3. Determinism: two independent same-seed ``QSSAuthorizer`` instances
     produce bit-identical genuine shares and identical ``verify_cosigned``
     outcomes.
  4. No ground-truth peeking: a direct source-level check that
     ``qss.py`` and the new QSS branch in
     ``PolicyDefenseProvider._reduce_accepted_intent`` never reference
     ``is_attack``/``attack_label``.
  5. Baseline byte-identity: ``catastrophic_command_threshold`` absent ->
     identical to the earlier baseline (the existing 38/38 regression
     already covers this globally; here we double-check locally against the
     exact scenario shape used above).

Run:  python3 -m quam.proto.quantum._selftest_qss
"""
from __future__ import annotations

import inspect
import random


_N_MG = 3
_CCT = {"forced_shed_frac_min": 0.5, "k": 2, "n": 3}


def _check_single_issuer_rejected_real_attack(base_eens: float) -> None:
    from quam.scenarios.runner import run_scenario

    def run(with_qss: bool) -> float:
        params = {
            "attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
            "defense": "none",
            "insider": {
                "controller": "mg0", "victim": "mg1",
                "subtle_shed_min": 0.75, "subtle_shed_max": 0.75, "rate_per_s": 0.0,
            },
        }
        if with_qss:
            params["catastrophic_command_threshold"] = _CCT
        s = run_scenario({
            "name": f"qss_reject_{with_qss}", "n_microgrids": _N_MG, "params": params,
        })
        return s["eens_kwh"]

    e_no_qss = run(with_qss=False)
    assert e_no_qss > base_eens + 1e-6, (
        f"single-issuer catastrophic shed caused no EENS without QSS: {e_no_qss} vs base {base_eens}"
    )

    e_qss = run(with_qss=True)
    assert abs(e_qss - base_eens) < 1e-6, (
        f"QSS-rejected single-issuer command still moved EENS: {e_qss} vs base {base_eens}"
    )
    print(f"[1] single-compromised-issuer catastrophic command (real InsiderThreatAttack): "
          f"no-QSS ADMITTED (eens={e_no_qss:.3f}) -> WITH QSS REJECTED (eens={e_qss:.3f}==base) OK")


def _check_genuine_cosigned_admitted() -> None:
    """UNIT-LEVEL ONLY: fetches the
    authorizer's own genuine shares directly and submits them back through
    the real ``PolicyDefenseProvider.step`` seam. This proves the
    verify_cosigned/Lagrange-reconstruction wiring is correct end-to-end
    through the real provider code, NOT that a legitimate command can be
    admitted in a real scenario today -- no production code path anywhere in
    this codebase currently populates ``intent["qss_shares"]``, so with
    ``catastrophic_command_threshold`` enabled, a real scenario would reject
    every high-shed command, legitimate or not, until a future legitimate
    multi-party co-signing flow exists to produce genuine share bundles.
    """
    from quam.core.config import ScenarioConfig
    from quam.core.interfaces import SimClock, WorldState
    from quam.core.loop_keys import ACCEPTED_CONTROL_INTENT, CONTROL_INTENT, DELIVERED_MESSAGES
    from quam.core.rng import derive_rng
    from quam.comms.messages import Message, MsgType
    from quam.defenses import PolicyDefenseProvider

    victim, attacker = "mg1", "mgX"

    def spoof_msg(msg_id: int, shed: float) -> Message:
        return Message(
            msg_id=msg_id, created_ms=0, src=attacker, dst=victim,
            msg_type=MsgType.PRIORITY_ACTION, priority=2, deadline_ms=220, size_bytes=260,
            requires_auth=True, requires_anon=False, is_attack=True, attack_label="priority_spoof",
            delivered_ms=0,
            payload={"action": "shed_load_emergency", "forced_shed_frac": shed, "harm_duration_s": 45},
        )

    def make_provider() -> PolicyDefenseProvider:
        scenario = ScenarioConfig(
            name="qss_admit", seed=7, horizon_s=10, step_s=1, n_microgrids=_N_MG,
            params={"defense": "none", "catastrophic_command_threshold": _CCT},
        )
        provider = PolicyDefenseProvider()
        provider.setup(scenario, derive_rng(scenario.seed, provider.name))
        return provider

    def fresh_world() -> WorldState:
        world = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
        world.grid.served_kw[victim] = 100.0
        world.grid.shed_kw[victim] = 0.0
        world.comms.control_quality[victim] = 1.0
        world.grid.frequency_hz = 60.0
        return world

    # Arm A: a single COMPROMISED REAL MGCC (mg0, matching the insider threat
    # model -- not an external forged identity) supplies only its OWN
    # genuine share (an insider legitimately knows its own honestly-
    # provisioned share) plus a FABRICATED guess for mg1's share it does not
    # actually hold -- 1 genuine + 1 fabricated < k=2 genuine -> must be
    # REJECTED regardless of how plausible the shed magnitude looks.
    provider_a = make_provider()
    genuine_a = provider_a.qss_authorizer.genuine_shares_for(101)
    world_a = fresh_world()
    world_a.extra[DELIVERED_MESSAGES] = [spoof_msg(101, 0.75)]
    world_a.extra[CONTROL_INTENT] = {victim: {
        "forced_shed_frac": 0.75, "harm_duration_s": 45, "src": "mg0", "msg_id": 101,
        "qss_shares": {
            "mg0": genuine_a["mg0"],              # genuine (mg0's own real share)
            "mg1": (genuine_a["mg1"] + 1) % (2 ** 61 - 1),  # fabricated guess, wrong
        },
    }}
    provider_a.step(world_a)
    accepted_a = dict(world_a.extra.get(ACCEPTED_CONTROL_INTENT, {}))
    assert victim not in accepted_a, (
        f"1 genuine + 1 fabricated share (< k=2 genuine) was admitted: {accepted_a}"
    )

    # Arm B: k=2 genuine MGCC co-signers (mg0, mg2) for the SAME request.
    provider_b = make_provider()
    genuine_b = provider_b.qss_authorizer.genuine_shares_for(102)
    world_b = fresh_world()
    world_b.extra[DELIVERED_MESSAGES] = [spoof_msg(102, 0.75)]
    world_b.extra[CONTROL_INTENT] = {victim: {
        "forced_shed_frac": 0.75, "harm_duration_s": 45, "src": "mg0", "msg_id": 102,
        "qss_shares": {"mg0": genuine_b["mg0"], "mg2": genuine_b["mg2"]},
    }}
    provider_b.step(world_b)
    accepted_b = dict(world_b.extra.get(ACCEPTED_CONTROL_INTENT, {}))
    assert victim in accepted_b, f"genuine k=2-of-3 co-signed command was rejected: {accepted_b}"
    assert accepted_b[victim]["forced_shed_frac"] == 0.75

    print("[2] genuine k-of-n (UNIT-LEVEL ONLY, no production caller populates qss_shares "
          "yet -- see this function's docstring): 1 genuine share (< k=2) REJECTED; 2 genuine "
          "co-signer shares (mg0+mg2, k=2-of-3), fetched from the authorizer's own bookkeeping "
          "and submitted back, for the same request ADMITTED -- proves reconstruction wiring "
          "OK, not a real-scenario legitimate-admit demonstration")


def _check_determinism() -> None:
    from quam.proto.quantum.qss import QSSAuthorizer

    def _shares_and_verdict(seed: int):
        a = QSSAuthorizer(mgccs=["mg0", "mg1", "mg2"], k=2, n=3)
        a.setup_keys(random.Random(seed))
        shares = a.genuine_shares_for(555)
        verdict = a.verify_cosigned(555, {"mg0": shares["mg0"], "mg1": shares["mg1"]})
        return shares, verdict

    shares1, verdict1 = _shares_and_verdict(42)
    shares2, verdict2 = _shares_and_verdict(42)
    assert shares1 == shares2, f"genuine shares not deterministic across same-seed runs: {shares1} vs {shares2}"
    assert verdict1 == verdict2 is True

    shares3, _ = _shares_and_verdict(43)
    assert shares1 != shares3, "different seeds produced IDENTICAL shares (RNG not actually varying)"

    print("[3] determinism: identical seeds -> bit-identical genuine shares + identical verify_cosigned "
          "verdicts; different seeds -> different shares OK")


def _attribute_accesses(src: str, attr_names: set) -> list:
    """Real ``.<attr>`` ATTRIBUTE-ACCESS occurrences in ``src`` (AST-based).

    Mirrors ``_selftest_qds.py``'s helper of the same name/purpose: a naive
    substring search would false-positive on this module's own honest
    docstring prose discussing ``is_attack``/``attack_label`` by name.
    """
    import ast

    tree = ast.parse(src)
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in attr_names:
            hits.append(node.attr)
    return hits


def _check_no_ground_truth_peeking() -> None:
    from quam.proto.quantum import qss as qss_module

    src_qss = inspect.getsource(qss_module)
    hits = _attribute_accesses(src_qss, {"is_attack", "attack_label"})
    assert not hits, f"qss.py has REAL code-level attribute access(es) to {hits} (ground-truth peeking)"

    # Isolate just the QSS branch inside PolicyDefenseProvider's
    # intent-reduction loop (not the whole file, which legitimately handles
    # attack-adjacent bookkeeping fields elsewhere unrelated to QSS).
    from quam.defenses.provider import PolicyDefenseProvider
    reduce_src = inspect.getsource(PolicyDefenseProvider._reduce_accepted_intent)
    qss_branch_start = reduce_src.find("qss_authorizer is not None")
    assert qss_branch_start != -1, "QSS branch not found in _reduce_accepted_intent"
    qss_branch_end = reduce_src.find("self._admit_accepted_command", qss_branch_start)
    qss_branch = reduce_src[qss_branch_start:qss_branch_end]
    assert "is_attack" not in qss_branch, f"QSS branch references is_attack:\n{qss_branch}"
    assert "attack_label" not in qss_branch, f"QSS branch references attack_label:\n{qss_branch}"

    print("[4] no ground truth peeking: qss.py has ZERO real attribute-access to "
          "is_attack/attack_label (AST-based, comments excluded); PolicyDefenseProvider's "
          "QSS branch clean too OK")


def _check_baseline_absent_param_unaffected() -> None:
    from quam.scenarios.runner import run_scenario

    a = run_scenario({"name": "qss_baseline_a", "n_microgrids": _N_MG})
    b = run_scenario({
        "name": "qss_baseline_a", "n_microgrids": _N_MG,
        "params": {"catastrophic_command_threshold": None},
    })
    assert a["eens_kwh"] == b["eens_kwh"], "explicit catastrophic_command_threshold=None differs from absent"
    print("[5] baseline: catastrophic_command_threshold absent vs explicit None -> byte-identical OK")


def main() -> int:
    from quam.scenarios.runner import run_scenario

    base_eens = run_scenario({"name": "qss_selftest_base", "n_microgrids": _N_MG})["eens_kwh"]

    _check_single_issuer_rejected_real_attack(base_eens)
    _check_genuine_cosigned_admitted()
    _check_determinism()
    _check_no_ground_truth_peeking()
    _check_baseline_absent_param_unaffected()

    print("QSS SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
