"""Deanonymization outcome records + calibration metrics.

Ported (cleaned) from v1 ``quam_microgrid/quam/metrics.py``: ``DeanonRecord``
(lines 102-116) and the ``summarize_privacy`` aggregation (lines 448-495). Kept
self-contained (no dependency on the v1 ``QuAMLogger``): :class:`DeanonReport`
collects per-event results and computes top-1 accuracy, non-abstain accuracy,
abstain rate, Brier score, and 10-bin Expected Calibration Error (ECE).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List

from .inference import clamp


def _nanmean(xs: List[float]) -> float:
    ys = [x for x in xs if isinstance(x, (int, float)) and not math.isnan(float(x))]
    return float(sum(ys) / len(ys)) if ys else float("nan")


@dataclass
class DeanonRecord:
    """One deanonymization attempt against a single QAN event."""

    event_id: str
    t_event_s: int
    receiver: str
    true_sender: str
    inferred_sender: str
    top1_prob: float
    entropy_bits: float
    top1_candidate: str = ""
    top2_prob: float = float("nan")
    top1_margin: float = float("nan")
    abstained: int = 0
    n_obs_window: int = 0
    prior_blend_weight: float = float("nan")


@dataclass
class DeanonReport:
    """Collect deanonymization results and summarize privacy/calibration metrics."""

    deanons: List[DeanonRecord] = field(default_factory=list)

    def record_deanon_result(
        self,
        *,
        event_id: str,
        t_event_s: int,
        receiver: str,
        true_sender: str,
        inferred_sender: str,
        top1_prob: float,
        entropy_bits: float,
        top1_candidate: str = "",
        top2_prob: float = float("nan"),
        top1_margin: float = float("nan"),
        abstained: int = 0,
        n_obs_window: int = 0,
        prior_blend_weight: float = float("nan"),
    ) -> None:
        self.deanons.append(DeanonRecord(
            event_id=str(event_id),
            t_event_s=int(t_event_s),
            receiver=str(receiver),
            true_sender=str(true_sender),
            inferred_sender=str(inferred_sender),
            top1_prob=float(top1_prob),
            entropy_bits=float(entropy_bits),
            top1_candidate=str(top1_candidate),
            top2_prob=float(top2_prob),
            top1_margin=float(top1_margin),
            abstained=int(abstained),
            n_obs_window=int(n_obs_window),
            prior_blend_weight=float(prior_blend_weight),
        ))

    def record_inference(
        self,
        *,
        event_id: str,
        t_event_s: int,
        receiver: str,
        true_sender: str,
        result: Dict[str, Any],
    ) -> None:
        """Convenience: record straight from a ``TrafficAnalyzer.infer_sender`` dict."""
        self.record_deanon_result(
            event_id=event_id,
            t_event_s=t_event_s,
            receiver=receiver,
            true_sender=true_sender,
            inferred_sender=result["top1"],
            top1_prob=result["top1_prob"],
            entropy_bits=result["entropy_bits"],
            top1_candidate=result.get("top1_candidate", result.get("top1", "")),
            top2_prob=result.get("top2_prob", float("nan")),
            top1_margin=result.get("top1_margin", float("nan")),
            abstained=1 if bool(result.get("abstained", False)) else 0,
            n_obs_window=int(result.get("n_obs_window", 0)),
            prior_blend_weight=result.get("prior_blend_weight", float("nan")),
        )

    def summarize_privacy(self) -> Dict[str, Any]:
        if not self.deanons:
            return {
                "n_events": 0,
                "deanon_top1_acc": float("nan"),
                "deanon_entropy_mean_bits": float("nan"),
                "deanon_top1prob_mean": float("nan"),
                "deanon_top1_acc_non_abstain": float("nan"),
                "deanon_abstain_rate": float("nan"),
                "deanon_brier_top1": float("nan"),
                "deanon_ece_top1": float("nan"),
            }

        n = len(self.deanons)
        correct_flags = [1 if (r.true_sender == r.inferred_sender) else 0 for r in self.deanons]
        correct = sum(correct_flags)
        non_abstain = [
            r for r in self.deanons
            if int(getattr(r, "abstained", 0)) == 0 and r.inferred_sender != "unknown"
        ]
        non_abstain_correct = sum(1 for r in non_abstain if r.true_sender == r.inferred_sender)

        probs = [clamp(float(r.top1_prob), 0.0, 1.0) for r in self.deanons]
        brier = _nanmean([(p - y) ** 2 for p, y in zip(probs, correct_flags)])

        # ECE on top-1 confidence (binary outcome: top-1 correct or not).
        n_bins = 10
        ece_sum = 0.0
        for i in range(n_bins):
            lo = i / n_bins
            hi = (i + 1) / n_bins
            if i < n_bins - 1:
                idx = [j for j, p in enumerate(probs) if lo <= p < hi]
            else:
                idx = [j for j, p in enumerate(probs) if lo <= p <= hi]
            if not idx:
                continue
            acc = sum(correct_flags[j] for j in idx) / len(idx)
            conf = sum(probs[j] for j in idx) / len(idx)
            ece_sum += abs(acc - conf) * (len(idx) / n)

        return {
            "n_events": n,
            "deanon_top1_acc": correct / n,
            "deanon_entropy_mean_bits": _nanmean([r.entropy_bits for r in self.deanons]),
            "deanon_top1prob_mean": _nanmean([r.top1_prob for r in self.deanons]),
            "deanon_top1_acc_non_abstain": (non_abstain_correct / len(non_abstain)) if non_abstain else float("nan"),
            "deanon_abstain_rate": _nanmean([float(int(getattr(r, "abstained", 0))) for r in self.deanons]),
            "deanon_brier_top1": brier,
            "deanon_ece_top1": ece_sum,
        }


__all__ = ["DeanonRecord", "DeanonReport"]
