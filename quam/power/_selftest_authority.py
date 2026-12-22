"""Self-test: control-authority model (coordination as a real security property).

Proves that with ``params["authority_model"]`` the SAME insider attack has DIFFERENT
leverage under different coordination — bounded by the control-authority structure
(``quam.power.authority_model``) — fixing the observation that coordination barely
changed attack outcomes. The structural rule was verified empirically before these
assertions.

Checks:
  1. authority_reach (unit): centralized -> 1.0 (single point of compromise); decentralized
     -> 0.0 (no cross-MG authority); consensus -> 0.0 for a lone/minority forger, 1.0 once
     the attacker controls a quorum (colluding_share >= quorum).
  2. Coordination now BITES: the same insider attack causes materially MORE harm (EENS)
     under centralized than under decentralized/consensus, where the cross-MG command is
     contained (~the no-attack baseline).
  3. Byte-identity: under centralized (reach 1.0) arming the model changes nothing; and
     absent params["authority_model"] a run is identical to a no-authority run.
  4. Quorum: an attacker controlling a consensus quorum regains full reach (harm returns).
  5. No ground-truth peeking (AST) + determinism.

Run:  python3 -m quam.power._selftest_authority
"""
from __future__ import annotations

import inspect


def _run(coord, authority=None):
    from quam.scenarios.runner import run_scenario
    p = {"attacks": ["insider"], "attack_start_s": 100, "attack_end_s": 500,
         "defense": "hardened", "defense_allowed_control_sources": ["mg1"],
         "insider": {"controller": "mg1", "victim": "mg2",
                     "subtle_shed_min": 0.10, "subtle_shed_max": 0.20, "rate_per_s": 0.2}}
    if authority is not None:
        p["authority_model"] = authority
    return run_scenario({"name": "auth", "horizon_s": 400.0, "coordination": coord,
                         "n_microgrids": 3, "params": p})


def _eens(s):
    return float(s["eens_kwh"])


def _check_reach_unit() -> None:
    from quam.power.authority_model import authority_reach
    assert authority_reach("centralized", 1 / 3, 0.5) == 1.0
    assert authority_reach("decentralized", 1 / 3, 0.5) == 0.0
    assert authority_reach("consensus", 1 / 3, 0.5) == 0.0      # lone forger out-voted
    assert authority_reach("consensus", 0.6, 0.5) == 1.0        # controls a quorum
    print("[1] authority_reach: centralized 1.0 (single point of compromise); decentralized 0.0 "
          "(no cross-MG authority); consensus 0.0 for a minority forger, 1.0 with a quorum OK")


def _check_coordination_bites() -> None:
    cen = _eens(_run("centralized", {"enabled": True}))
    dec = _eens(_run("decentralized", {"enabled": True}))
    con = _eens(_run("consensus", {"enabled": True}))
    # The same attack: full harm under centralized, contained under decentralized/consensus.
    assert cen > dec + 1.0, f"centralized should suffer MORE harm than decentralized ({cen} vs {dec})"
    assert cen > con + 1.0, f"centralized should suffer MORE harm than consensus ({cen} vs {con})"
    assert abs(dec - con) < 1e-9, "decentralized and consensus (minority) should both contain it"
    print(f"[2] coordination BITES: same insider -> centralized EENS {cen:.2f} vs decentralized "
          f"{dec:.2f} / consensus {con:.2f} (cross-MG attack contained where no node has authority) OK")


def _check_byte_identity() -> None:
    # Centralized reach == 1.0 -> arming the model is a no-op.
    on = _eens(_run("centralized", {"enabled": True}))
    off = _eens(_run("centralized", None))
    assert abs(on - off) < 1e-9, f"centralized authority-on must equal off ({on} vs {off})"
    # Absent the param entirely -> inert (the empty-stats snapshot, no scaling).
    s = _run("decentralized", None)
    assert s.get("authority_stats", {}) == {}, "authority_stats present when unarmed"
    print("[3] byte-identity: centralized reach 1.0 is a no-op (on==off); absent the param the "
          "provider is inert (no authority_stats) OK")


def _check_quorum() -> None:
    minority = _eens(_run("consensus", {"colluding_share": 0.2}))   # < quorum -> contained
    quorum = _eens(_run("consensus", {"colluding_share": 0.7}))     # >= quorum -> full reach
    assert quorum > minority + 1.0, (
        f"an attacker controlling a consensus quorum should regain full reach "
        f"(quorum EENS {quorum} should exceed minority {minority})"
    )
    print(f"[4] quorum: a minority forger is contained (EENS {minority:.2f}) but an attacker "
          f"controlling a quorum regains full reach (EENS {quorum:.2f}) OK")


def _check_no_peek_and_determinism() -> None:
    import ast
    from quam.power.authority_model import AuthorityModelProvider
    src = inspect.getsource(AuthorityModelProvider)
    reads = [n.attr for n in ast.walk(ast.parse(src))
             if isinstance(n, ast.Attribute) and n.attr in ("is_attack", "attack_label")
             and isinstance(n.ctx, ast.Load)]
    assert not reads, f"AuthorityModelProvider READS a ground-truth label {reads}"
    d1 = _eens(_run("decentralized", {"enabled": True}))
    d2 = _eens(_run("decentralized", {"enabled": True}))
    assert abs(d1 - d2) < 1e-9, "authority model not deterministic"
    print("[5] no ground-truth peeking (structural control-plane rule, AST-clean) + deterministic OK")


def main() -> int:
    _check_reach_unit()
    _check_coordination_bites()
    _check_byte_identity()
    _check_quorum()
    _check_no_peek_and_determinism()
    print("AUTHORITY MODEL SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
