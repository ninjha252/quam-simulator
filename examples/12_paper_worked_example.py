# SPDX-License-Identifier: BSD-3-Clause
"""Three-microgrid campus command-forgery example using the public deployment API."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from quam.analysis.batch import aggregate
from quam.deploy import DeploymentSpec, run_deployment
from quam.quantum.primitives.qds_math import qds_key_bits_required
from quam.crypto.pqc_math import sig_message_overhead_bytes, sig_op_latency_s


LABELS = ("no_attack", "no_defense", "pqc_mldsa", "qds")
METRICS = ("eens_kwh", "forged_admitted", "key_consumed_bits")
DISPLAY_LABELS = {"no_attack": "No attack", "no_defense": "No defense", "qds": "QDS"}
BACKEND_LABELS = {"ml_dsa_65": "PQC (ML-DSA-65)",
                  "keyed_standin": "PQC (keyed stand-in)"}


def labels_for(payload: dict) -> dict:
    """Use the backend recorded by the run in every displayed variant label."""
    labels = dict(DISPLAY_LABELS)
    backend = backend_for(payload)
    if backend not in BACKEND_LABELS:
        raise ValueError(f"unexpected PQC signature backend: {backend!r}")
    labels["pqc_mldsa"] = BACKEND_LABELS[backend]
    return labels


def backend_for(payload: dict) -> str:
    """Reject a result that combines different signature backends."""
    backends = {row["variants"]["pqc_mldsa"]["pqc_sig_backend"]
                for row in payload["per_seed"]}
    if len(backends) != 1:
        raise ValueError(f"expected one PQC signature backend, got {backends!r}")
    return backends.pop()


def format_number(value) -> str:
    """Four significant digits; whole numbers print without a decimal point."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, float):
        return format(value, ".4g")
    return str(value)


def _interval(values: list[float]) -> dict:
    """Library Student-t interval for the mean, plus unrounded observations."""
    result = aggregate(values, confidence=0.95).as_dict()
    return {"mean": result["mean"], "ci_low": result["ci_low"],
            "ci_high": result["ci_high"], "ci_method": result["ci_method"],
            "values": values}


def run(seed: int = 2027, seeds: int = 20, quick: bool = False) -> dict:
    if seeds < 2:
        raise ValueError("at least two seeds are required for a confidence interval")
    source = Path(__file__).resolve().parents[1] / "quam" / "deploy" / "examples" / "campus.yaml"
    campus = DeploymentSpec.from_yaml(str(source)).to_dict()
    campus.update(name="campus_command_forgery", horizon_s=40.0 if quick else 120.0,
                  power_backend="analytic", quantum_backend="analytic")
    campus["threat"] = {
        "attacks": ["insider"], "attack_start_s": 5, "attack_end_s": 35 if quick else 110,
        "insider": {"controller": "mg1", "victim": "mg2", "subtle_shed_min": 0.08,
                    "subtle_shed_max": 0.20, "rate_per_s": 0.5},
        "legit_traffic": {"signer": "mg1", "dst": "mg2", "period_s": 8,
                          "start_s": 3, "end_s": 37 if quick else 115,
                          "diagnostics": True},
    }
    defenses = {
        "no_attack": {"defense": "none"},
        "no_defense": {"defense": "none"},
        "pqc_mldsa": {"defense": "hardened", "defense_allowed_control_sources": ["mg1"],
                       "pqc_command_signing": True},
        "qds": {"defense": "hardened", "defense_allowed_control_sources": ["mg1"],
                "command_signing": "qds"},
    }
    observations = {label: {metric: [] for metric in METRICS} for label in LABELS}
    per_seed = []
    for run_seed in range(seed, seed + seeds):
        one_seed = {"seed": run_seed, "variants": {}}
        for label in LABELS:
            spec = dict(campus, seed=run_seed, defense=defenses[label])
            if label == "no_attack":
                spec["threat"] = dict(campus["threat"], attacks=[])
            result = run_deployment(spec)
            kpis = result["defense_kpis"]
            legit = result["threat_stats"].get("legit_traffic", {})
            signed = int(legit.get("legit_signed", 0))
            # A QDS signature consumes this many bits from each of two QKD links.
            key_bits = 2 * qds_key_bits_required(128) * signed
            values = {"eens_kwh": float(result["eens_kwh"]),
                      "forged_admitted": int(kpis["attack_allowed_count"]),
                      "key_consumed_bits": key_bits,
                      "forged_attempted": int(kpis["n_attack_action_msgs"]),
                      "legit_admitted": int(kpis["legit_allowed_count"]),
                      "legit_emitted": int(legit.get("legit_emitted", 0)),
                      "legit_signed": signed,
                      "legit_pqc_marked": int(legit.get("legit_pqc_marked", 0)),
                      "pqc_sig_backend": kpis.get("pqc_sig_backend"),
                      "pqc_sig_signed": int(kpis.get("pqc_sig_signed", 0)),
                      "pqc_sig_verified_ok": int(kpis.get("pqc_sig_verified_ok", 0)),
                      "pqc_sig_verify_fail": int(kpis.get("pqc_sig_verify_fail", 0)),
                      "pqc_sig_replay_blocked": int(kpis.get("pqc_sig_replay_blocked", 0)),
                      "pqc_sig_bytes_total": int(kpis.get("pqc_sig_bytes_total", 0))}
            one_seed["variants"][label] = values
            for metric in METRICS:
                observations[label][metric].append(values[metric])
        no_traffic = run_deployment(dict(campus, seed=run_seed, defense={"defense": "none"},
                                         threat={"attacks": []}))
        one_seed["no_traffic_eens_kwh"] = float(no_traffic["eens_kwh"])
        per_seed.append(one_seed)
    pqc_backend = backend_for({"per_seed": per_seed})
    real_pqc = pqc_backend == "ml_dsa_65"
    return {"seed": seed, "n_seeds": seeds, "quick": quick,
            "scenario": {"deployment": "quam/deploy/examples/campus.yaml",
                         "n_microgrids": 3, "horizon_s": campus["horizon_s"],
                         "power_backend": "analytic", "quantum_backend": "analytic",
                         "attack": "credentialed command forgery from mg1 to mg2",
                         "pqc_limit": "Command signatures use ML-DSA-65 when available. The keyed stand-in fallback is labelled in each result. Compute costs are modeled from cited cycle counts."},
            "cost_per_command": {
                label: {"authentication_wire_bytes": (sig_message_overhead_bytes() if real_pqc else 32) if label == "pqc_mldsa" else "not modeled",
                        "qkd_key_bits": 2 * qds_key_bits_required(128) if label == "qds" else 0,
                        "sign_compute_cost_s": sig_op_latency_s("sign") if label == "pqc_mldsa" and real_pqc else "not modeled",
                        "verification_compute_cost_s": sig_op_latency_s("verify") if label == "pqc_mldsa" and real_pqc else "not modeled"}
                for label in LABELS},
            "summary": {label: {metric: _interval(observations[label][metric])
                                for metric in METRICS} for label in LABELS},
            "per_seed": per_seed}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="write the result JSON to this file")
    parser.add_argument("--seed", type=int, default=2027)
    parser.add_argument("--seeds", type=int, default=20)
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    result = run(seed=args.seed, seeds=args.seeds, quick=args.quick)
    labels = labels_for(result)
    print("variant             EENS kWh [95% t CI]       forged admitted [95% t CI]    key bits [95% t CI]")
    for label, row in result["summary"].items():
        cells = [f"{format_number(row[m]['mean'])} [{format_number(row[m]['ci_low'])}, "
                 f"{format_number(row[m]['ci_high'])}]" for m in METRICS]
        print(f"{labels[label]:<19} " + "    ".join(cells))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
