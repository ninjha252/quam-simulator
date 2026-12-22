"""Self-test for the reproducibility artifact.

Runs the three headline results as multi-seed batches and asserts the QUALITATIVE
findings hold (robust across machines — does not depend on the machine-specific
exact-value manifest, which the user-facing `python3 -m quam.analysis.reproduce`
checks separately):
  H1 — a raised BB84 QBER raises grid EENS (quantum-layer -> power-layer harm).
  H2 — a real InsiderThreatAttack raises EENS; Q-BA restores baseline (built-in scenario).
  H3 — the same closure on the campus DEPLOYMENT (insider -> Q-BA restore).
Plus reproducibility: two runs of the headline batches are bit-identical.

Uses a small seed set for speed. Run:  python3 -m quam.analysis._selftest_reproduce
"""
from __future__ import annotations

_SEEDS = [1, 2, 3, 4]


def _check_headlines_hold() -> None:
    from quam.analysis.reproduce import run_headlines, check_headlines

    results = run_headlines(seeds=_SEEDS)
    fails = check_headlines(results)
    assert not fails, "headline reproducibility failed:\n  - " + "\n  - ".join(fails)
    h1 = (results["H1_baseline"].mean("eens_kwh"), results["H1_highqber"].mean("eens_kwh"))
    h2 = (results["H2_baseline"].mean("eens_kwh"), results["H2_attack"].mean("eens_kwh"),
          results["H2_qba"].mean("eens_kwh"))
    h3 = (results["H3_baseline"].mean("eens_kwh"), results["H3_attack"].mean("eens_kwh"),
          results["H3_qba"].mean("eens_kwh"))
    print(f"[1] headlines hold (mean EENS over {len(_SEEDS)} seeds): "
          f"H1 QBER {h1[0]:.2f}->{h1[1]:.2f}; "
          f"H2 Q-BA {h2[0]:.2f}->{h2[1]:.2f}->{h2[2]:.2f}; "
          f"H3 campus {h3[0]:.2f}->{h3[1]:.2f}->{h3[2]:.2f} (attack harms, defense restores) OK")


def _check_reproducible() -> None:
    from quam.analysis.reproduce import run_headlines

    a = run_headlines(seeds=_SEEDS)
    b = run_headlines(seeds=_SEEDS)
    for name in a:
        for m in a[name].metrics:
            assert a[name].raw[m] == b[name].raw[m], f"headline {name}.{m} not reproducible"
    print("[2] reproducibility: two runs of the headline batches are bit-identical (per-seed raw values) OK")


def main() -> int:
    _check_headlines_hold()
    _check_reproducible()
    print("ANALYSIS REPRODUCE SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
