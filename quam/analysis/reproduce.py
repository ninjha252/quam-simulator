"""Reproducibility artifact — regenerate the headline results.

One command re-runs QuAM v2's headline findings as **multi-seed batches** (mean +
confidence interval) and checks each against a checked-in manifest, so the
results are reproducible from a released artifact (the exit
criterion). Pure reuse of :func:`quam.analysis.batch.run_batch` — it touches no
provider, so it cannot perturb the regression.

Headlines (each already individually tested elsewhere; here they are gathered,
multi-seeded, and reproducibility-checked):

* **H1 — quantum-link degradation → grid EENS.** A raised BB84 QBER degrades
  control quality, which raises Expected-Energy-Not-Served — the direct
  quantum-layer → power-layer coupling that the simulator is built to study.
* **H2 — quantum-defense closure (Q-BA).** A real ``InsiderThreatAttack``
  forging a catastrophic shed raises EENS far above baseline; arming Q-BA
  restores it to baseline (the forged decision is rejected).
* **H3 — deployment closure.** The same closure ON A USER-DESCRIBED
  campus deployment (the productization headline): insider attack → Q-BA restore.

Usage::

    python3 -m quam.analysis.reproduce            # run + check against the manifest
    python3 -m quam.analysis.reproduce --regen     # regenerate the manifest (this machine)
    python3 -m quam.analysis.reproduce --show       # run + print the mean±CI tables

Determinism: every run is fully seed-determined, so a fixed seed set reproduces
bit-for-bit on a given machine; the manifest stores each headline metric's mean
with a tolerance (default tight — these are deterministic).
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .batch import BatchResult, run_batch

_MANIFEST = os.path.join(os.path.dirname(__file__), "reproduce_manifest.json")

# Fixed seed set for the headline batches (kept small so the artifact runs fast).
_SEEDS = [1, 2, 3, 4, 5, 6, 7, 8]

# Absolute tolerance for the reproducibility check. All three headlines use the
# ANALYTIC backend (pure-Python float math -> deterministic + machine-portable),
# so a tight tolerance holds; a tiny floor still absorbs any float-repr noise.
_TOL = 1e-6


_CAMPUS_YAML = os.path.join(os.path.dirname(__file__), "..", "deploy", "examples", "campus.yaml")


def _campus_spec(threat=None, defense=None) -> Dict[str, Any]:
    """The campus archetype as a dict spec (analytic backend for a fast,
    backend-agnostic cyber closure), optionally armed with threat/defense."""
    import yaml
    with open(os.path.normpath(_CAMPUS_YAML)) as fh:
        d = yaml.safe_load(fh) or {}
    d["power_backend"] = "analytic"   # fast, backend-agnostic defense gate
    if threat is not None:
        d["threat"] = threat
    if defense is not None:
        d["defense"] = defense
    return d


def _insider_threat() -> Dict[str, Any]:
    return {"attacks": ["insider"], "attack_start_s": 20, "attack_end_s": 100,
            "insider": {"controller": "mg0", "victim": "mg1",
                        "subtle_shed_min": 0.75, "subtle_shed_max": 0.75, "rate_per_s": 0.0}}


def _qba_defense() -> Dict[str, Any]:
    return {"byzantine_agreement": {"f": 1},
            "byzantine_agreement_threshold": {"forced_shed_frac_min": 0.5}}


def run_headlines(seeds: List[int] = None, confidence: float = 0.95) -> Dict[str, BatchResult]:
    """Run all headline results as multi-seed batches; return {name: BatchResult}."""
    seeds = list(seeds or _SEEDS)
    out: Dict[str, BatchResult] = {}

    # H1 — quantum-link degradation → grid EENS (a raised BB84 QBER lowers control
    # quality, which raises EENS). The direct quantum→power coupling.
    out["H1_baseline"] = run_batch({"name": "H1_baseline", "n_microgrids": 3, "horizon_s": 600.0},
                                   seeds, run="scenario", confidence=confidence, metrics=["eens_kwh"])
    out["H1_highqber"] = run_batch({"name": "H1_highqber", "n_microgrids": 3, "horizon_s": 600.0,
                                    "params": {"quantum_base_qber": 0.08}},
                                   seeds, run="scenario", confidence=confidence, metrics=["eens_kwh"])

    # H2 — Q-BA closure on the built-in 4-mg consensus scenario.
    def s5(with_qba):
        p = {"coordination": "consensus", "attacks": ["insider"],
             "attack_start_s": 100, "attack_end_s": 500, "defense": "none",
             "insider": {"controller": "mg0", "victim": "mg1",
                         "subtle_shed_min": 0.75, "subtle_shed_max": 0.75, "rate_per_s": 0.0}}
        if with_qba:
            p["byzantine_agreement"] = {"f": 1}
            p["byzantine_agreement_threshold"] = {"forced_shed_frac_min": 0.5}
        return {"name": f"H2_{'qba' if with_qba else 'attack'}", "n_microgrids": 4, "params": p}
    out["H2_baseline"] = run_batch({"name": "H2_baseline", "n_microgrids": 4,
                                    "params": {"coordination": "consensus"}}, seeds,
                                   run="scenario", confidence=confidence, metrics=["eens_kwh"])
    out["H2_attack"] = run_batch(s5(False), seeds, run="scenario", confidence=confidence, metrics=["eens_kwh"])
    out["H2_qba"] = run_batch(s5(True), seeds, run="scenario", confidence=confidence, metrics=["eens_kwh"])

    # H3 — campus deployment closure (analytic).
    out["H3_baseline"] = run_batch(_campus_spec(), seeds, run="deployment",
                                   confidence=confidence, metrics=["eens_kwh"])
    out["H3_attack"] = run_batch(_campus_spec(threat=_insider_threat()), seeds, run="deployment",
                                 confidence=confidence, metrics=["eens_kwh"])
    out["H3_qba"] = run_batch(_campus_spec(threat=_insider_threat(), defense=_qba_defense()), seeds,
                              run="deployment", confidence=confidence, metrics=["eens_kwh"])
    return out


def check_headlines(results: Dict[str, BatchResult]) -> List[str]:
    """Assert the QUALITATIVE headline findings hold (robust across machines).
    Returns a list of failure strings (empty = all headlines reproduced)."""
    fails: List[str] = []

    # H1: a raised QBER raises grid EENS (quantum-layer -> power-layer harm).
    base = results["H1_baseline"].mean("eens_kwh")
    hi = results["H1_highqber"].mean("eens_kwh")
    if not (hi > base + 1e-6):
        fails.append(f"H1: high QBER did not raise EENS ({base:.4f} -> {hi:.4f})")

    # H2: attack raises EENS above baseline; Q-BA restores baseline.
    for tag in ("H2", "H3"):
        base = results[f"{tag}_baseline"].mean("eens_kwh")
        atk = results[f"{tag}_attack"].mean("eens_kwh")
        dfd = results[f"{tag}_qba"].mean("eens_kwh")
        if not (atk > base + 1e-6):
            fails.append(f"{tag}: insider attack caused no harm ({base:.4f} -> {atk:.4f})")
        if abs(dfd - base) > 1e-6:
            fails.append(f"{tag}: Q-BA did not restore baseline ({dfd:.4f} vs base {base:.4f})")
    return fails


def _flatten(results: Dict[str, BatchResult]) -> Dict[str, Dict[str, float]]:
    return {name: {m: br.metrics[m].mean for m in br.metrics} for name, br in results.items()}


def check_manifest(results: Dict[str, BatchResult]) -> List[str]:
    """Assert each headline metric mean matches the checked-in manifest within
    tolerance (exact reproducibility). Empty list = reproduced."""
    if not os.path.exists(_MANIFEST):
        return [f"manifest {_MANIFEST} not found (run with --regen on this machine first)"]
    with open(_MANIFEST) as fh:
        manifest = json.load(fh)
    fails: List[str] = []
    flat = _flatten(results)
    for name, metrics in manifest.get("results", {}).items():
        tol = _TOL
        for m, expected in metrics.items():
            got = flat.get(name, {}).get(m)
            if got is None:
                fails.append(f"{name}.{m}: missing from this run")
            elif abs(got - expected) > tol:
                fails.append(f"{name}.{m}: {got:.6g} != manifest {expected:.6g} (tol {tol})")
    return fails


def write_manifest(results: Dict[str, BatchResult]) -> None:
    manifest = {"seeds": _SEEDS, "n_seeds": len(_SEEDS), "results": _flatten(results)}
    with open(_MANIFEST, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)


def main(argv: List[str] = None) -> int:
    import sys
    argv = argv if argv is not None else sys.argv[1:]
    regen = "--regen" in argv
    show = "--show" in argv

    results = run_headlines()

    if show:
        for name, br in results.items():
            print(br.summary_table())

    # The qualitative headlines must always hold.
    qual = check_headlines(results)
    for f in qual:
        print(f"[HEADLINE FAIL] {f}")

    if regen:
        write_manifest(results)
        print(f"manifest regenerated: {_MANIFEST} ({len(_SEEDS)} seeds)")
        return 0 if not qual else 1

    exact = check_manifest(results)
    for f in exact:
        print(f"[MANIFEST FAIL] {f}")

    ok = not qual and not exact
    print("REPRODUCE OK" if ok else "REPRODUCE FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
