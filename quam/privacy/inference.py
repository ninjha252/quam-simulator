"""Traffic-analysis deanonymization adversary for QAN.

Ported (cleaned) from v1 ``quam_microgrid/quam/threat.py``:
  * ``softmax`` / ``entropy_bits`` / ``clamp`` helpers (lines 72-92);
  * ``QANEventSpec`` (lines 685-693);
  * ``TrafficAnalyzer`` (lines 695-961).

The analyzer ingests passively-observed :class:`~quam.privacy.observation.Observation`
events, is *armed* on a specific :class:`QANEventSpec`, and produces a posterior
over the candidate senders for the anonymized notification, plus a top-1 guess
(or an explicit ``"unknown"`` abstention) and calibration-ready confidences.

The capability gap across attacker scopes (``global >= node_tap >= edge_tap``)
arises from two faithfully-ported mechanisms:
  1. the observability filter (``AttackerObservationConfig.is_observable``), and
  2. per-scope signal gain + prior-blend tables that regularize the posterior
     toward uniform as observability shrinks.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from quam.comms.messages import Message
from .observation import (
    AttackerObservationConfig,
    Observation,
    ObservationScope,
)


# ---------------------------------------------------------------------------
# Small numeric helpers (ported verbatim from v1 threat.py)
# ---------------------------------------------------------------------------

def clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


def softmax(scores: Dict[str, float], temperature: float = 2.0) -> Dict[str, float]:
    """Numerically-stable softmax over a name->score map (temperature > 0)."""
    if not scores:
        return {}
    t = max(1e-6, float(temperature))
    m = max(scores.values())
    exps = {k: math.exp((v - m) / t) for k, v in scores.items()}
    s = sum(exps.values())
    n = len(scores)
    return {k: (exps[k] / s) if s > 0 else (1.0 / n) for k in scores}


def entropy_bits(posterior: Dict[str, float]) -> float:
    """Shannon entropy of a posterior, in bits."""
    h = 0.0
    for p in posterior.values():
        if p > 1e-15:
            h -= p * math.log2(p)
    return h


# ---------------------------------------------------------------------------
# QAN event specification
# ---------------------------------------------------------------------------

@dataclass
class QANEventSpec:
    """One anonymous-notification event the analyzer reasons about."""

    sender_candidates: List[str]
    receiver: str
    t_event_s: int
    window_s: int = 5
    mixing_delay_ms: int = 40
    cover_rate_per_s: float = 3.0


# ---------------------------------------------------------------------------
# Traffic analysis adversary
# ---------------------------------------------------------------------------

class TrafficAnalyzer:
    """Passive traffic-analysis adversary producing a sender posterior.

    Defaults are tuned (as in v1) so that under strong anonymity the posterior is
    near-uniform; abstain thresholds are kept low so calibration can be *measured*
    rather than collapsing to all-``unknown`` predictions.
    """

    def __init__(
        self,
        sender_candidates: List[str],
        *,
        softmax_temperature: float = 0.80,
        abstain_top1_prob: float = 0.10,
        abstain_margin: float = 0.0,
        min_window_obs: int = 1,
        weak_evidence_obs: int = 3,
        weak_prior_weight: float = 0.05,
        observation_cfg: Optional[AttackerObservationConfig] = None,
    ):
        self.sender_candidates = list(sender_candidates)
        self._obs: List[Observation] = []
        self._event: Optional[QANEventSpec] = None
        self.softmax_temperature = max(1e-6, float(softmax_temperature))
        self.abstain_top1_prob = clamp(float(abstain_top1_prob), 0.0, 1.0)
        self.abstain_margin = clamp(float(abstain_margin), 0.0, 1.0)
        self.min_window_obs = max(0, int(min_window_obs))
        self.weak_evidence_obs = max(1, int(weak_evidence_obs))
        self.weak_prior_weight = clamp(float(weak_prior_weight), 0.0, 1.0)
        self.observation_cfg = observation_cfg or AttackerObservationConfig()

        # Sender-feature weights are intentionally modest to avoid overconfident
        # posteriors while still exposing a capability gap across attacker scopes.
        self._feature_weights = {
            "count": 0.60,
            "offset": 0.55,
            "near": 0.75,
            "burst": 0.25,
        }
        # Lower observability should reduce effective signal from the same
        # metadata and increase regularization toward a uniform prior.
        self._scope_signal_gain = {
            ObservationScope.GLOBAL: 1.00,
            ObservationScope.NODE_TAP: 0.65,
            ObservationScope.EDGE_TAP: 0.45,
        }
        self._scope_prior_blend = {
            ObservationScope.GLOBAL: 0.55,
            ObservationScope.NODE_TAP: 0.72,
            ObservationScope.EDGE_TAP: 0.82,
        }

    # -- observation intake --------------------------------------------------

    def observe(self, obs: Observation) -> None:
        """Record one passively-observed event."""
        self._obs.append(obs)

    def observe_message(self, msg: Message, *, link_u: str = "", link_v: str = "") -> None:
        """Build and record an :class:`Observation` from an emitted message.

        Mirrors v1 ``make_emit_with_observer``: for anonymized traffic the wire
        observables are *masked* to a uniform ``anon_meta`` signature so a passive
        observer cannot separate real notifications from cover by type/size alone.
        ``link_u``/``link_v`` annotate the physical link, enabling node/edge taps.
        """
        requires_anon = bool(getattr(msg, "requires_anon", False))
        if requires_anon:
            obs_type = "anon_meta"
            obs_size = 200
            obs_channel = "anon"
        else:
            mt = msg.msg_type
            obs_type = mt.value if hasattr(mt, "value") else str(mt)
            obs_size = int(msg.size_bytes)
            obs_channel = obs_type
        self.observe(Observation(
            t_ms=int(msg.created_ms),
            src=msg.src,
            dst=msg.dst,
            msg_type=obs_type,
            size_bytes=obs_size,
            requires_anon=requires_anon,
            obs_channel=obs_channel,
            link_u=str(link_u),
            link_v=str(link_v),
        ))

    def clear_observations(self) -> None:
        self._obs.clear()

    def arm_event(self, event: QANEventSpec, *, clear_obs: bool = False) -> None:
        """Arm the analyzer for a specific QAN event.

        By default the observation history is kept so post-run inference can still
        access messages emitted during the event window.
        """
        self._event = event
        if clear_obs:
            self._obs.clear()

    # -- internal helpers ----------------------------------------------------

    def _is_observable(self, obs: Observation) -> bool:
        return self.observation_cfg.is_observable(obs)

    def _blend_uniform_prior(self, posterior: Dict[str, float], weight: float) -> Dict[str, float]:
        if not posterior:
            return {}
        n = len(posterior)
        if n <= 0:
            return {}
        w = clamp(float(weight), 0.0, 1.0)
        if w <= 0.0:
            return posterior
        u = 1.0 / n
        out = {k: (1.0 - w) * float(v) + w * u for k, v in posterior.items()}
        z = sum(out.values())
        return {k: (v / z if z > 0 else u) for k, v in out.items()}

    @staticmethod
    def _zscore_map(values: Dict[str, float]) -> Dict[str, float]:
        if not values:
            return {}
        keys = list(values.keys())
        arr = [float(values[k]) for k in keys]
        mu = sum(arr) / len(arr)
        var = sum((x - mu) ** 2 for x in arr) / max(1, len(arr))
        sd = max(1e-6, math.sqrt(var))
        return {k: (float(values[k]) - mu) / sd for k in keys}

    # -- inference -----------------------------------------------------------

    def infer_sender(self) -> Dict[str, Any]:
        """Infer the most likely true sender for the armed event.

        Returns a dict with the full ``posterior``, the top-1 guess (``top1``,
        ``"unknown"`` when abstaining), confidences (``top1_prob``/``top2_prob``/
        ``top1_margin``), abstention flag, observation count, prior-blend weight,
        and posterior ``entropy_bits``.
        """
        if self._event is None:
            n = len(self.sender_candidates) or 1
            top1 = self.sender_candidates[0] if self.sender_candidates else ""
            return {
                "posterior": {s: 1.0 / n for s in self.sender_candidates},
                "top1": top1,
                "top1_candidate": top1,
                "top1_prob": 1.0 / n,
                "top2_prob": 1.0 / n if n > 1 else 0.0,
                "top1_margin": 0.0,
                "abstained": False,
                "n_obs_window": 0,
                "prior_blend_weight": 0.0,
                "entropy_bits": math.log2(n) if n > 1 else 0,
                "features": {},
            }

        e = self._event
        t0_ms = e.t_event_s * 1000
        lo = (e.t_event_s - e.window_s) * 1000
        hi = (e.t_event_s + e.window_s) * 1000

        window_obs = [
            o for o in self._obs
            if lo <= o.t_ms <= hi
            and o.dst == e.receiver
            and bool(getattr(o, "requires_anon", False))
            and self._is_observable(o)
        ]

        # Receiver is not a valid sender candidate for the event.
        candidate_senders = [s for s in e.sender_candidates if s != e.receiver]
        if not candidate_senders:
            candidate_senders = list(e.sender_candidates)

        feats: Dict[str, Dict[str, float]] = {}
        for s in candidate_senders:
            obs_s = [o for o in window_obs if o.src == s]
            count = float(len(obs_s))

            if obs_s:
                closest_offset_ms = float(min(abs(o.t_ms - t0_ms) for o in obs_s))
            else:
                closest_offset_ms = float(e.window_s * 1000 + 1)

            mid = t0_ms
            early_ct = float(sum(1 for o in obs_s if o.t_ms <= mid))
            late_ct = float(sum(1 for o in obs_s if o.t_ms > mid))
            burst = (early_ct - late_ct) / (count + 1e-9) if count > 0 else 0.0

            near_event_ms = 500
            near_event_ct = float(sum(1 for o in obs_s if abs(o.t_ms - t0_ms) <= near_event_ms))
            feats[s] = {
                "count": count,
                "closest_offset_ms": closest_offset_ms,
                "near_event_ct": near_event_ct,
                "burst": burst,
            }

        count_map = {k: float(v["count"]) for k, v in feats.items()}
        offset_map = {k: float(v["closest_offset_ms"]) for k, v in feats.items()}
        near_map = {k: float(v["near_event_ct"]) for k, v in feats.items()}
        burst_map = {k: float(v["burst"]) for k, v in feats.items()}

        z_count = self._zscore_map(count_map)
        z_offset = self._zscore_map(offset_map)
        z_near = self._zscore_map(near_map)
        z_burst = self._zscore_map(burst_map)

        scope = self.observation_cfg.scope
        signal_gain = self._scope_signal_gain.get(scope, 0.65)
        anon_damp = 0.65 if e.window_s > 0 else 1.0
        w_count = self._feature_weights["count"] * signal_gain * anon_damp
        w_offset = self._feature_weights["offset"] * signal_gain * anon_damp
        w_near = self._feature_weights["near"] * signal_gain * anon_damp
        w_burst = self._feature_weights["burst"] * signal_gain * anon_damp

        scores: Dict[str, float] = {}
        for s in feats.keys():
            scores[s] = (
                w_count * z_count.get(s, 0.0)
                - w_offset * z_offset.get(s, 0.0)
                + w_near * z_near.get(s, 0.0)
                + w_burst * z_burst.get(s, 0.0)
            )

        effective_temp = self.softmax_temperature / max(0.25, signal_gain)
        post = softmax(scores, temperature=effective_temp)

        n_obs_window = len(window_obs)
        anon_share = (
            sum(1 for o in window_obs if bool(getattr(o, "requires_anon", False))) / n_obs_window
            if n_obs_window > 0 else 0.0
        )
        n_candidates = max(1, len(candidate_senders))
        seen_candidates = sum(1 for s in candidate_senders if feats.get(s, {}).get("count", 0.0) > 0.0)
        coverage = seen_candidates / n_candidates

        base_blend = self._scope_prior_blend.get(scope, 0.72)
        anon_blend = 0.15 if anon_share > 0.80 else 0.05
        coverage_blend = (1.0 - coverage) * 0.35
        weak_blend = 0.0
        if n_obs_window < self.weak_evidence_obs:
            evidence_frac = n_obs_window / max(1, self.weak_evidence_obs)
            weak_blend = self.weak_prior_weight * (1.0 - evidence_frac)
        blend_w = clamp(base_blend + anon_blend + coverage_blend + weak_blend, 0.0, 0.95)
        post = self._blend_uniform_prior(post, blend_w)

        if post:
            ranked = sorted(post.items(), key=lambda kv: kv[1], reverse=True)
            top1_candidate = ranked[0][0]
            top1_prob = float(ranked[0][1])
            top2_prob = float(ranked[1][1]) if len(ranked) > 1 else 0.0

            # Avoid fixed sender bias when posteriors are effectively tied.
            # Deterministic lexicographic MAP creates artificial over-accuracy.
            band_eps = 0.01
            top_band = [k for (k, p) in ranked if (top1_prob - float(p)) <= band_eps]
            if len(top_band) > 1:
                key = f"{e.t_event_s}:{e.receiver}:{n_obs_window}:{len(top_band)}"
                h = int(hashlib.sha256(key.encode("utf-8")).hexdigest()[:8], 16)
                top1_candidate = sorted(top_band)[h % len(top_band)]
                top1_prob = float(post.get(top1_candidate, top1_prob))
                vals = sorted((float(v) for v in post.values()), reverse=True)
                top2_prob = vals[1] if len(vals) > 1 else 0.0
        else:
            top1_candidate = ""
            top1_prob = 0.0
            top2_prob = 0.0

        top1_margin = max(0.0, top1_prob - top2_prob)
        abstained = (
            (n_obs_window < self.min_window_obs)
            or (top1_prob < self.abstain_top1_prob)
            or (top1_margin < self.abstain_margin)
        )
        top1 = "unknown" if abstained else top1_candidate

        return {
            "posterior": post,
            "top1": top1,
            "top1_candidate": top1_candidate,
            "top1_prob": top1_prob,
            "top2_prob": top2_prob,
            "top1_margin": top1_margin,
            "abstained": abstained,
            "n_obs_window": n_obs_window,
            "anon_share": anon_share,
            "observability_coverage": coverage,
            "scope_signal_gain": signal_gain,
            "prior_blend_weight": blend_w,
            "entropy_bits": float(entropy_bits(post)),
            "features": feats,
        }


__all__ = [
    "clamp",
    "softmax",
    "entropy_bits",
    "QANEventSpec",
    "TrafficAnalyzer",
]
