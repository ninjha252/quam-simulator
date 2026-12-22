"""Re-run or read prior evaluation artifacts, preserving their original scope."""
from __future__ import annotations

import json
import math
from time import perf_counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def _row(id, module, feature, method, reference, citation, expected, tolerance,
         measured, verdict, notes, runtime, seed=2027):
    return dict(id=id, module=module, feature=feature, method=method,
                reference=reference, citation=citation, expected=expected,
                tolerance=tolerance, measured=measured, verdict=verdict,
                seed=seed, runtime_s=round(runtime, 6), notes=notes)


def defense(quick=False):
    start = perf_counter()
    from quam.defenses._selftest_legit_roc import _run
    metrics = ("false_allow_rate", "false_block_rate", "true_allow_rate")
    try:
        qc, _ = _run(command_signing="qds")
        cc, _ = _run(command_signing="none")
        data = {"qds": {k: qc.get(k) for k in metrics},
                "classical": {k: cc.get(k) for k in metrics},
                "legit_qds": qc.get("n_legit_action_msgs"),
                "legit_classical": cc.get("n_legit_action_msgs")}
        valid = all(isinstance(data[name][key], (int, float)) and
                    math.isfinite(data[name][key]) and 0 <= data[name][key] <= 1
                    for name in ("qds", "classical") for key in metrics)
        valid &= all(isinstance(data[key], int) and data[key] > 0
                     for key in ("legit_qds", "legit_classical"))
        ok = valid and qc["true_allow_rate"] > 0 and cc["true_allow_rate"] > 0
        if ok:
            ok = (qc["false_allow_rate"] < cc["false_allow_rate"] and
                  qc["false_block_rate"] <= cc["false_block_rate"])
        return _row("V-D1", "defenses", "Forged-command operating points",
                    "Re-run E6 legitimate and insider-forgery scenario", "Classical vs QDS on matched traffic",
                    "QuAM quam/defenses/_selftest_legit_roc.py, "
                    "scenario fixture and acceptance criteria.", "QDS lower forgery admission without more false blocks",
                    "directional", data, "PASS" if ok else "FAIL",
                    "Two operating points on an internal signed-vs-unsigned fixture, not an ROC sweep "
                    "or field traffic. Missing/nonfinite rates and absent legitimate admission fail.",
                    perf_counter()-start, seed=7)
    except Exception as exc:
        return _row("V-D1", "defenses", "Defense operating points", "Re-run E6", "Internal E6",
                    "quam/defenses/_selftest_legit_roc.py", None, None, None, "FAIL", repr(exc),
                    perf_counter()-start, seed=7)


def ner(quick=False):
    start = perf_counter()
    path = ROOT / "results/c2b/final.json"
    if not path.exists():
        return _row("V-H1", "hybrid", "NER vs baselines", "Read C2b final evaluation",
                    "schema-only and regex-only", str(path), None, None, None, "SKIPPED",
                    "C2b final artifact absent.", perf_counter()-start, seed=[17, 23, 31])
    data = json.loads(path.read_text())
    held = data["sets"]["held-out"]
    measured = {name: {metric: held[name]["headline"][metric]
                       for metric in ("free_text_f1", "sensitive_recall", "over_protection")}
                for name in ("schema", "regex", "BERT", "hybrid(BERT)")}
    best = measured["hybrid(BERT)"]["free_text_f1"]["mean"]
    baseline = max(measured[x]["free_text_f1"]["mean"] for x in ("schema", "regex"))
    return _row("V-H1", "hybrid", "NER free-text accuracy", "Read held-out C2b artifact",
                "schema-only and regex-only internal baselines",
                "QuAM results/c2b/final.json, sets.held-out; "
                "project review", dict(best_baseline_f1=baseline),
                "hybrid BERT mean F1 above both baselines", measured,
                "PASS" if best > baseline else "FAIL", "The difference must be read with the stored "
                "95% CIs; this row does not claim statistically significant superiority. "
                "BERT source seeds are 17, 23, 31; schema and regex are deterministic.",
                perf_counter()-start, seed=[17, 23, 31])


def run(quick=False):
    return [defense(quick), ner(quick)]
