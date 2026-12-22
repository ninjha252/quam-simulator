"""Sensitivity of the headline comparative claims to the assumed parameters.

WHAT THIS DOES
--------------
Each headline claim of the evidence (worked example 12, the Q-day study, the
architecture study, the four-arm study, the HNDL comparison) is written as a per-seed
testable inequality on named metrics (``CLAIMS``). The assumed parameters are then moved
one at a time over a 5-point grid (and once jointly, at an adverse corner) while every seed
runs the claim's arms, and the report says, per claim x parameter cell, whether the claim
HOLDS, FLIPS AT a value, FAILS AT NOMINAL, is INERT (the knob moved nothing it should move)
or is NOT APPLICABLE (the scenario has no such quantity).

Built on :func:`quam.analysis.batch.run_batch` (batching, seeding, CI aggregation) with the
additive ``summary_fn`` hook; this module only lifts nested summary values into flat numeric
metrics (:func:`extract`, module level so it pickles) and judges the claims.

DECISION RULES (stated once, applied everywhere)
-------------------------------------------------
* A claim is judged PER SEED on the same seed list for every arm. A grid point HOLDS iff the
  claim's inequality is satisfied on EVERY seed (``ok_frac == 1``); otherwise it FAILS.
* A cell is HOLDS when every grid point holds and the sentinel metric moved over the grid;
  INERT when the sentinel did not move (an unread knob must never read as robustness);
  FAILS AT NOMINAL when the nominal point itself fails; otherwise FLIPS AT, reported as a
  bracket ``(last holding point, first failing point)`` with the mean and 95% Student-t CI of
  the claim's paired margin at the failing point. Failing points are listed in grid order.
* The margin is the claim's own paired quantity (seed-wise), aggregated with
  :func:`quam.analysis.batch.aggregate`. Deterministic claims give a zero-width CI.

PARAMETER MAPPINGS (the model has no direct knob for some, so each mapping is stated)
-------------------------------------------------------------------------------------
* ``qkd_distance_km``  -> ``quantum_link_distance_km`` (every link).
* ``fiber_loss_db_km`` -> only the product alpha*L enters ``QKDLinkParameters.distance_factor``
  (10^(-alpha L / 10)), so alpha is mapped EXACTLY to an equivalent distance
  ``L_eff = L * alpha / 0.2`` on the same parameter.
* ``detector_eff``     -> ``QKDLinkParameters.detector_efficiency`` is NOT read by the key-rate
  path (``distance_factor`` ignores it). It is mapped to a proportional scaling of the raw
  key rate, ``quantum_base_refill_bps = 2000 * eta / 0.15`` (raw rate proportional to the
  detection efficiency; QBER and dark-count effects are NOT modelled). The proportionality is
  an ASSUMED mapping.
* ``link_jitter_scale``-> ``params.jitter = {enabled, scale}`` (per-hop delay variation). The
  per-hop link loss probability is not scenario-settable, so link DROP rate is not swept.
* ``inertia_scale``    -> multiplier on ``dynamics.h_smr_s`` (3.0 s) and ``h_gfm_inverter_s``
  (2.0 s); only meaningful where a ``dynamics`` block exists (the Industroyer cases).
"""
from __future__ import annotations

import copy
import math
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .batch import BatchResult, aggregate, run_batch

DEFAULT_SEEDS: Tuple[int, ...] = tuple(range(101, 113))   # 12 seeds
NOMINAL_RAW_RATE_BPS = 2000.0     # quantum provider default base refill
NOMINAL_DET_EFF = 0.15            # QKDLinkParameters default
NOMINAL_FIBER_DB_KM = 0.20        # QKDLinkParameters default (SMF-28 @ 1550 nm)
NOMINAL_DIST_KM = 10.0            # quantum provider default distance


# ---------------------------------------------------------------------------
# Flat metric extraction (module level -> picklable for n_workers > 1)
# ---------------------------------------------------------------------------

_TOP = ("eens_kwh", "served_kwh", "mean_key_rate_bps", "mean_qber", "mean_control_quality")
_KPI = ("n_attack_action_msgs", "attack_allowed_count", "attack_blocked_count",
        "legit_allowed_count", "legit_blocked_count")
_LEGIT = ("legit_emitted", "legit_signed", "legit_pqc_marked")
_COMMS = ("mean_jitter_ms", "delivered_on_time", "delivered_late", "dropped_loss")
_HNDL = ("recoverable_secret_bits", "classical_secret_bits_recoverable",
         "pqc_secret_bits_recoverable", "qkd_secret_bits_recoverable",
         "harvested_secret_bits")


def _num(v: Any) -> Optional[float]:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return float(v) if math.isfinite(v) else None


def extract(summary: Dict[str, Any]) -> Dict[str, float]:
    """Lift the nested values the claims need into flat numeric metrics."""
    out: Dict[str, float] = {}
    for k in _TOP:
        v = _num(summary.get(k))
        if v is not None:
            out[k] = v
    for prefix, src, keys in (
            ("kpi.", summary.get("defense_kpis") or {}, _KPI),
            ("legit.", ((summary.get("threat_stats") or {}).get("legit_traffic") or {}), _LEGIT),
            ("comms.", summary.get("comms_stats") or {}, _COMMS),
            ("hndl.", summary.get("hndl_stats") or {}, _HNDL)):
        for k in keys:
            v = _num(src.get(k))
            if v is not None:
                out[prefix + k] = v
    fs = summary.get("freq_stats") or {}
    if fs:
        # Same convention as quam.paper.sl_matrix._nadir: a collapse reads as its crossing.
        collapsed = bool(fs.get("collapsed"))
        nad = fs.get("collapse_frequency_hz") if collapsed else fs.get("freq_nadir_hz", 60.0)
        v = _num(nad if nad is not None else 60.0)
        if v is not None:
            out["nadir_hz"] = v
        out["collapsed"] = 1.0 if collapsed else 0.0
    return out


# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Param:
    key: str
    label: str
    unit: str
    grid: Tuple[float, ...]
    nominal: float
    justification: str


PARAMS: Dict[str, Param] = {
    "attacker": Param("attacker", "attacker strength", "(per claim)", (), 0.0, "per claim, see CLAIMS"),
    "qkd_distance_km": Param(
        "qkd_distance_km", "QKD link distance", "km", (10.0, 40.0, 70.0, 100.0, 150.0), 10.0,
        "10 km is the simulator default; 40-100 km spans metropolitan to the GYS/decoy-state "
        "range of Lo-Ma-Chen 2005 and Ma et al. 2005 (about 140 km practical limit), 150 km "
        "is beyond it"),
    "fiber_loss_db_km": Param(
        "fiber_loss_db_km", "fiber loss", "dB/km", (0.17, 0.20, 0.25, 0.35, 0.50), 0.20,
        "0.17 dB/km ultra-low-loss and 0.20 dB/km SMF-28 at 1550 nm (datasheet values), "
        "0.25-0.35 aged or spliced plant, 0.50 dB/km stressed deployed fiber (ASSUMED upper end)"),
    "detector_eff": Param(
        "detector_eff", "detector efficiency", "fraction", (0.05, 0.10, 0.15, 0.25, 0.80), 0.15,
        "0.10-0.25 InGaAs avalanche photodiodes (datasheet range), 0.05 a degraded unit "
        "(ASSUMED), 0.80 superconducting nanowire detectors (published 0.7-0.9)"),
    "link_jitter_scale": Param(
        "link_jitter_scale", "link delay variation (jitter scale)", "x declared jitter",
        (0.0, 1.0, 2.0, 4.0, 8.0), 0.0,
        "0 = jitter model off (default); 1 = the link profiles' declared jitter; 2-8 stress "
        "values (ASSUMED, no datasheet range)"),
    "inertia_scale": Param(
        "inertia_scale", "system inertia H", "x (H_smr 3.0 s, H_gfm 2.0 s)",
        (0.5, 0.75, 1.0, 1.5, 2.0), 1.0,
        "scales the cited ranges of quam.power.dynamics: synchronous 2-10 s (x0.5-2 gives "
        "1.5-6 s) and grid-forming inverter 1-4 s (x0.5-2 gives 1-4 s)"),
}

#: Which sentinel metric each parameter must move for a cell to count as exercised.
SENTINEL: Dict[str, Tuple[str, ...]] = {
    "qkd_distance_km": ("mean_key_rate_bps",),
    "fiber_loss_db_km": ("mean_key_rate_bps",),
    "detector_eff": ("mean_key_rate_bps",),
    "link_jitter_scale": ("comms.mean_jitter_ms",),
    "inertia_scale": ("nadir_hz", "collapsed"),
}


# ---------------------------------------------------------------------------
# Scenario families: arms -> (run kind, overrides)
# ---------------------------------------------------------------------------

Arms = Dict[str, Tuple[str, Dict[str, Any]]]


def _campus_arms() -> Arms:
    """Example 12 (campus command forgery), same specs as examples/12_paper_worked_example.py."""
    from pathlib import Path
    from ..deploy.spec import DeploymentSpec
    src = Path(__file__).resolve().parents[1] / "deploy" / "examples" / "campus.yaml"
    campus = DeploymentSpec.from_yaml(str(src)).to_dict()
    campus.update(name="campus_command_forgery", horizon_s=120.0,
                  power_backend="analytic", quantum_backend="analytic")
    threat = {
        "attacks": ["insider"], "attack_start_s": 5, "attack_end_s": 110,
        "insider": {"controller": "mg1", "victim": "mg2", "subtle_shed_min": 0.08,
                    "subtle_shed_max": 0.20, "rate_per_s": 0.5},
        "legit_traffic": {"signer": "mg1", "dst": "mg2", "period_s": 8,
                          "start_s": 3, "end_s": 115, "diagnostics": True},
    }
    defenses = {
        "no_attack": {"defense": "none"},
        "no_defense": {"defense": "none"},
        "pqc_marker": {"defense": "hardened", "defense_allowed_control_sources": ["mg1"],
                       "pqc_command_signing": True},
        "qds": {"defense": "hardened", "defense_allowed_control_sources": ["mg1"],
                "command_signing": "qds"},
    }
    arms: Arms = {}
    for label, d in defenses.items():
        spec = dict(copy.deepcopy(campus), defense=copy.deepcopy(d),
                    threat=copy.deepcopy(threat))
        if label == "no_attack":
            spec["threat"]["attacks"] = []
        arms[label] = ("deployment", spec)
    return arms


def _qday_arms() -> Arms:
    from ..paper import qday
    from ..net import qtopology as qt
    arms: Arms = {}
    signer = qt.authorities("cluster")[0]
    for arm in qday._ARMS:
        arms[f"{arm}:healthy"] = ("scenario", qday._arm(arm).to_dict())
        for when in qday._WINDOWS:
            fire = qday._FIRE_S[when]
            s = qday._arm(arm).with_attack("spoof", controller=signer, start_s=fire,
                                           end_s=fire + 10.0, **qday._SPOOF)
            arms[f"{arm}:{when}"] = ("scenario", s.to_dict())
    return arms


_STAR_TARGETS = ("mg1", "mg2", "mg3")


def _star_arms() -> Arms:
    """Augmented (SL4 RBAC + QDS on the star's links) vs pure quantum (QDS on the mesh, no
    classical controls), live, on the authority's flows mg0 -> t (architectures check [3])."""
    from ..paper import architectures as ar
    from ..net import qtopology as qt
    star = qt.architecture(ar._N, "star")["comms_links"]
    mesh = qt.architecture(ar._N, "mesh")["comms_links"]
    arms: Arms = {}
    for kind, keyed, sl4 in (("aug", star, True), ("pure", mesh, False)):
        for t in _STAR_TARGETS:
            s = (ar._base().with_params(qkd_links=list(keyed), qds_protected_mgs=[t],
                                        legit_traffic=dict(ar._LEGIT, signer="mg0", dst=t)))
            if sl4:
                s = s.with_defense("sl4")
                s = s.with_params(defense_allowed_control_sources=["mg0"])
            s = s.with_defense("qds").with_attack("spoof", controller="mg0", victim=t, **ar._SPOOF)
            arms[f"{kind}:{t}"] = ("scenario", s.to_dict())
    return arms


def _industroyer_arms(case_key: str, arm_names: Sequence[str]) -> Arms:
    from ..paper import four_arm as fa
    case = {c[0]: c for c in fa.CASES}[case_key]
    _k, _label, _plane, clean_b, attack, _metric, _ml, _better = case
    arms: Arms = {"clean": ("scenario", clean_b().to_dict())}
    for a in arm_names:
        arms[a] = ("scenario", fa.ARMS[a](attack(clean_b())).to_dict())
    return arms


def _hndl_arms() -> Arms:
    base = {"name": "hndl_exposure", "horizon_s": 20.0, "n_microgrids": 3,
            "coordination": "centralized"}
    return {
        "classical": ("scenario", dict(base, params={
            "power_backend": "analytic", "pqc": {"key_exchange": "X25519"},
            "hndl": {"crqc_epoch_s": 10.0}})),
        "pqc": ("scenario", dict(base, params={
            "power_backend": "analytic", "pqc": True, "hndl": {"crqc_epoch_s": 10.0}})),
    }


# ---------------------------------------------------------------------------
# Parameter application
# ---------------------------------------------------------------------------

def _root(kind: str, o: Dict[str, Any]) -> Dict[str, Any]:
    """The dict whose keys become scenario params (spread of ``defense`` for deployments)."""
    if kind == "deployment":
        return o.setdefault("defense", {})
    return o.setdefault("params", {})


def _apply_common(kind: str, o: Dict[str, Any], key: str, value: float) -> None:
    """Apply a physical-layer parameter (the mappings documented in the module docstring)."""
    r = _root(kind, o)
    if key == "qkd_distance_km":
        r["quantum_link_distance_km"] = float(value)
    elif key == "fiber_loss_db_km":
        r["quantum_link_distance_km"] = NOMINAL_DIST_KM * float(value) / NOMINAL_FIBER_DB_KM
    elif key == "detector_eff":
        r["quantum_base_refill_bps"] = NOMINAL_RAW_RATE_BPS * float(value) / NOMINAL_DET_EFF
    elif key == "link_jitter_scale":
        r["jitter"] = {"enabled": True, "scale": float(value)}
    elif key == "inertia_scale":
        dyn = (o.get("params") or {}).get("dynamics")
        if isinstance(dyn, dict):
            dyn["h_smr_s"] = 3.0 * float(value)
            dyn["h_gfm_inverter_s"] = 2.0 * float(value)
    else:
        raise KeyError(key)


def _apply_combined(kind: str, o: Dict[str, Any], assign: Dict[str, float]) -> None:
    """Apply several parameters. Distance and fiber loss compose on the same quantity
    (L_eff = L * alpha / 0.2) instead of overwriting each other."""
    a = dict(assign)
    dist = a.pop("qkd_distance_km", None)
    fib = a.pop("fiber_loss_db_km", None)
    if dist is not None or fib is not None:
        d = NOMINAL_DIST_KM if dist is None else float(dist)
        f = NOMINAL_FIBER_DB_KM if fib is None else float(fib)
        _root(kind, o)["quantum_link_distance_km"] = d * f / NOMINAL_FIBER_DB_KM
    for k, v in a.items():
        _apply_common(kind, o, k, v)


# attacker-strength appliers, one per family: (kind, overrides, value) -> None
def _atk_campus(kind, o, v):
    if o["threat"].get("attacks"):
        o["threat"]["insider"]["rate_per_s"] = float(v)


def _atk_spoof(kind, o, v):
    sp = (o.get("params") or {}).get("spoof")
    if isinstance(sp, dict):
        sp["forced_shed_frac"] = float(v)


def _atk_industroyer(kind, o, v):
    ind = (o.get("params") or {}).get("industroyer")
    if isinstance(ind, dict):
        ind["gen_loss_frac"] = float(v)


def _atk_hndl(kind, o, v):
    o["params"]["hndl"]["pqc_break_epoch_s"] = float(v)


# ---------------------------------------------------------------------------
# Claims
# ---------------------------------------------------------------------------

# A judge maps {arm: {metric: [per-seed values]}} -> (ok list, margin list), seed-aligned.
Raw = Dict[str, Dict[str, List[float]]]
Judge = Callable[[Raw, int], Tuple[List[bool], List[Optional[float]]]]


def _per_seed(n: int, fn: Callable[[int], Tuple[bool, Optional[float]]]):
    ok, mg = [], []
    for i in range(n):
        a, b = fn(i)
        ok.append(bool(a))
        mg.append(None if b is None or not math.isfinite(b) else float(b))
    return ok, mg


def _j_hndl(raw: Raw, n: int):
    def f(i):
        c = raw["classical"]["hndl.classical_secret_bits_recoverable"][i]
        p = raw["pqc"]["hndl.recoverable_secret_bits"][i]
        q = max(raw["classical"]["hndl.qkd_secret_bits_recoverable"][i],
                raw["pqc"]["hndl.qkd_secret_bits_recoverable"][i])
        return (c > 0 and p == 0 and q == 0), c - p
    return _per_seed(n, f)


def _j_forged_blocked(raw: Raw, n: int):
    def f(i):
        q, nd, na = raw["qds"], raw["no_defense"], raw["no_attack"]
        ok = (q["kpi.attack_allowed_count"][i] == 0 and q["kpi.n_attack_action_msgs"][i] > 0
              and nd["eens_kwh"][i] > na["eens_kwh"][i])
        return ok, nd["eens_kwh"][i] - q["eens_kwh"][i]
    return _per_seed(n, f)


def _j_legit_vs_pqc(raw: Raw, n: int):
    def f(i):
        d = raw["qds"]["kpi.legit_allowed_count"][i] - raw["pqc_marker"]["kpi.legit_allowed_count"][i]
        return d >= 0, d
    return _per_seed(n, f)


def _j_qday(raw: Raw, n: int):
    tol = 1e-9

    def f(i):
        ok = True
        harm_classical_after = None
        for arm in ("classical", "pqc", "quantum"):
            h = raw[f"{arm}:healthy"]
            for label in ("healthy", "before", "after"):
                m = raw[f"{arm}:{label}"]
                # No false rejects. A command still in flight at the horizon is neither
                # allowed nor blocked, so allowed == emitted is NOT required.
                if m["kpi.legit_blocked_count"][i] != 0 or m["kpi.legit_allowed_count"][i] <= 0:
                    ok = False
                if label == "healthy":
                    continue
                forged = m["kpi.n_attack_action_msgs"][i]
                blocked = m["kpi.attack_blocked_count"][i]
                admitted = not (forged > 0 and blocked >= forged)
                harm = m["eens_kwh"][i] - h["eens_kwh"][i]
                expect_admit = (arm == "classical" and label == "after")
                if forged <= 0 or admitted != expect_admit:
                    ok = False
                if expect_admit:
                    harm_classical_after = harm
                    if harm <= tol:
                        ok = False
                elif abs(harm) > tol:
                    ok = False
        return ok, harm_classical_after
    return _per_seed(n, f)


def _star_protected(m: Dict[str, List[float]], i: int) -> bool:
    forged = m["kpi.n_attack_action_msgs"][i]
    return (forged > 0 and m["kpi.attack_blocked_count"][i] >= forged
            and m["kpi.legit_blocked_count"][i] == 0 and m["kpi.legit_allowed_count"][i] > 0)


def _j_star(raw: Raw, n: int):
    def f(i):
        a = sum(_star_protected(raw[f"aug:{t}"], i) for t in _STAR_TARGETS)
        p = sum(_star_protected(raw[f"pure:{t}"], i) for t in _STAR_TARGETS)
        return (a == len(_STAR_TARGETS) and a >= p), float(a - p)
    return _per_seed(n, f)


def _residual(raw: Raw, arm: str, i: int) -> Optional[float]:
    clean, none = raw["clean"]["nadir_hz"][i], raw["none"]["nadir_hz"][i]
    den = none - clean
    if abs(den) < 1e-9:
        return None            # the attack no longer bites at this setting
    return abs((raw[arm]["nadir_hz"][i] - clean) / den)


def _j_ind_kc(raw: Raw, n: int):
    def f(i):
        rc, rp, rf = (_residual(raw, a, i) for a in ("classical", "pqc", "field"))
        if None in (rc, rp, rf):
            return False, None
        return (rc > 0.5 and rp <= 0.5 and rf <= 0.5), rc - rp
    return _per_seed(n, f)


def _j_ind_aug(raw: Raw, n: int):
    def f(i):
        d = raw["augmented"]["nadir_hz"][i] - raw["quantum"]["nadir_hz"][i]
        bites = abs(raw["none"]["nadir_hz"][i] - raw["clean"]["nadir_hz"][i]) >= 1e-9
        return (bites and d > 0), d
    return _per_seed(n, f)


@dataclass
class Claim:
    cid: str
    text: str                 # the claim as a testable inequality, with the paper source
    margin_label: str
    arms: Callable[[], Arms]
    judge: Judge
    attacker: Optional[Param]                       # attacker-strength knob for this claim
    attacker_apply: Optional[Callable[..., None]]
    applicable: Tuple[str, ...]                     # physical parameter keys that enter
    na_reason: Dict[str, str]
    corner: Optional[Tuple[Tuple[str, float], Tuple[str, float]]]
    corner_note: str = ""


_NO_QKD = "the scenario has no QKD link or key pool; no quantum quantity to move"
_NO_DYN = "no dynamics block in this scenario, so there is no inertia to scale"
_NO_COMMS = "no delivery-gated communication path in the claim"

CLAIMS: Dict[str, Claim] = {
    "C1_hndl": Claim(
        "C1_hndl",
        "After the CRQC epoch the classical (X25519) link's harvested secrets are recoverable "
        "(bits > 0) while ML-KEM and QKD links leak 0 bits "
        "(examples/12 + pqc_compare.hndl_exposure_curve; I1).",
        "classical recoverable bits minus ML-KEM recoverable bits", _hndl_arms, _j_hndl,
        Param("attacker", "time the attacker also breaks ML-KEM (pqc_break_epoch_s)", "s (horizon 20 s; 25 = never in horizon)",
              (0.0, 5.0, 10.0, 15.0, 25.0), 25.0,
              "ASSUMED: the claim presumes ML-KEM stays unbroken; the grid moves a hypothetical "
              "ML-KEM break (CRQC epoch fixed at 10 s) from before harvest to beyond the horizon"),
        _atk_hndl, (),
        {"qkd_distance_km": "HNDL reads the key-establishment ledger, which carries no QKD quantity",
         "fiber_loss_db_km": "HNDL reads the key-establishment ledger, which carries no QKD quantity",
         "detector_eff": "HNDL reads the key-establishment ledger, which carries no QKD quantity",
         "link_jitter_scale": "the harvest is a ledger count, independent of link delay",
         "inertia_scale": _NO_DYN},
        None, "only one parameter enters this claim, so no two-parameter corner exists"),
    "C2a_qds_blocks_forgery": Claim(
        "C2a_qds_blocks_forgery",
        "Campus forgery: the undefended arm is harmed (EENS(no_defense) > EENS(no_attack)) and "
        "the QDS arm admits 0 forged commands out of >0 attempted (examples/12).",
        "EENS(no_defense) minus EENS(qds), kWh", _campus_arms, _j_forged_blocked,
        Param("attacker", "insider command rate", "msg/s", (0.1, 0.25, 0.5, 1.0, 2.0), 0.5,
              "ASSUMED: 0.5 msg/s is the example's value; the grid spans 5x slower to 4x faster"),
        _atk_campus, ("qkd_distance_km", "fiber_loss_db_km", "detector_eff", "link_jitter_scale"),
        {"inertia_scale": _NO_DYN},
        (("qkd_distance_km", 150.0), ("fiber_loss_db_km", 0.50)), ""),
    "C2b_qds_legit_vs_pqc": Claim(
        "C2b_qds_legit_vs_pqc",
        "Campus legitimate service under attack: legit admitted by the QDS arm >= legit admitted "
        "by the PQC-marker arm (comparative, no absolute threshold; both admit 10/15 at the "
        "published baseline) (examples/12).",
        "legit admitted(qds) minus legit admitted(pqc_marker), commands", _campus_arms,
        _j_legit_vs_pqc,
        Param("attacker", "insider command rate", "msg/s", (0.1, 0.25, 0.5, 1.0, 2.0), 0.5,
              "ASSUMED: 0.5 msg/s is the example's value; the grid spans 5x slower to 4x faster"),
        _atk_campus, ("qkd_distance_km", "fiber_loss_db_km", "detector_eff", "link_jitter_scale"),
        {"inertia_scale": _NO_DYN},
        (("qkd_distance_km", 150.0), ("fiber_loss_db_km", 0.50)), ""),
    "C3_qday": Claim(
        "C3_qday",
        "Q-day with legitimate service: the classical arm admits the forgery only after the CRQC "
        "epoch (harm > 0) while PQC and QDS block it before and after with no harm, and no arm "
        "blocks a legitimate command (legit blocked = 0, legit admitted > 0; a command still in flight at the horizon is not a rejection) (quam.paper.qday).",
        "classical-arm harm after Q-day, kWh", _qday_arms, _j_qday,
        Param("attacker", "forged shed fraction", "fraction of load", (0.10, 0.20, 0.30, 0.40, 0.60),
              0.30, "ASSUMED: 0.30 passes SL4's content checks (qday docstring); the grid spans "
              "implausibly small to implausibly large demands"),
        _atk_spoof, ("qkd_distance_km", "fiber_loss_db_km", "detector_eff", "link_jitter_scale"),
        {"inertia_scale": _NO_DYN},
        (("qkd_distance_km", 150.0), ("fiber_loss_db_km", 0.50)), ""),
    "C4_star_vs_mesh": Claim(
        "C4_star_vs_mesh",
        "Live N=4: augmented (SL4 RBAC + QDS on the 3 star links) protects every target (forgery "
        "blocked, 0 legit blocked) and does at least as well as pure quantum (QDS on 6 mesh links), "
        "on the authority's flows mg0 -> t (quam.paper.architectures check [3]). The link-count "
        "half (n-1 vs n(n-1)/2) is combinatorial and not a physical-parameter claim.",
        "targets protected by augmented minus by pure quantum", _star_arms, _j_star,
        Param("attacker", "forged shed fraction", "fraction of load", (0.10, 0.20, 0.30, 0.40, 0.60),
              0.30, "ASSUMED: 0.30 is the study's value; the grid spans implausibly small to large"),
        _atk_spoof, ("qkd_distance_km", "fiber_loss_db_km", "detector_eff", "link_jitter_scale"),
        {"inertia_scale": _NO_DYN},
        (("qkd_distance_km", 150.0), ("fiber_loss_db_km", 0.50)), ""),
    "C5_industroyer_key_compromise": Claim(
        "C5_industroyer_key_compromise",
        "Industroyer with the classical command key recovered, on frequency nadir residual: "
        "classical (SL4) residual > 0.5 while PQC and augmented+field (QKD to each relay) are <= 0.5 "
        "(quam.paper.four_arm ind_kc_classical). A residual with no attack bite is a failure.",
        "residual(classical) minus residual(pqc)",
        lambda: _industroyer_arms("ind_kc_classical", ("none", "classical", "pqc", "field")),
        _j_ind_kc,
        Param("attacker", "generation lost to the breaker trip", "fraction of nominal", (0.05, 0.10, 0.20, 0.35, 0.50),
              0.5, "ASSUMED: 0.5 is the industroyer default (cf. Ukraine 2016 about 200 MW of a "
              "regional load, scaled to this microgrid); the island collapses (nadir floor 57.0 Hz) from about 0.15 up, so 0.05-0.10 probe the unsaturated range"),
        _atk_industroyer, ("qkd_distance_km", "fiber_loss_db_km", "detector_eff", "link_jitter_scale",
                           "inertia_scale"), {},
        (("inertia_scale", 0.5), ("qkd_distance_km", 150.0)), ""),
    "C6_augmented_vs_quantum": Claim(
        "C6_augmented_vs_quantum",
        "Industroyer (IEC-104 breaker), availability on frequency nadir: augmented (SL4 + QDS + QMA) "
        "has a higher nadir than pure quantum (QDS + QMA + QBA) because inter-controller QKD does "
        "not reach the relay (I4; quam.paper.four_arm).",
        "nadir(augmented) minus nadir(quantum), Hz",
        lambda: _industroyer_arms("industroyer", ("none", "quantum", "augmented")), _j_ind_aug,
        Param("attacker", "generation lost to the breaker trip", "fraction of nominal", (0.05, 0.10, 0.20, 0.35, 0.50),
              0.5, "ASSUMED: 0.5 is the industroyer default; collapse (57.0 Hz floor) from about 0.15 up"),
        _atk_industroyer, ("qkd_distance_km", "fiber_loss_db_km", "detector_eff", "link_jitter_scale",
                           "inertia_scale"), {},
        (("inertia_scale", 2.0), ("gen_loss", 0.10)), ""),
}


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def _arm_metrics(arms: Arms, seeds: Sequence[int], n_workers: int) -> Raw:
    raw: Raw = {}
    for name, (kind, overrides) in arms.items():
        res: BatchResult = run_batch(overrides, seeds, run=kind, summary_fn=extract,
                                     n_workers=n_workers)
        raw[name] = {k: list(v) for k, v in res.raw.items()}
    return raw


def _apply_point(claim: Claim, arms: Arms, assign: Dict[str, float]) -> Arms:
    out: Arms = {}
    for name, (kind, ov) in arms.items():
        o = copy.deepcopy(ov)
        phys = {k: v for k, v in assign.items() if k != "attacker" and k != "gen_loss"}
        if phys:
            _apply_combined(kind, o, phys)
        if "attacker" in assign and claim.attacker_apply is not None:
            claim.attacker_apply(kind, o, assign["attacker"])
        if "gen_loss" in assign:
            _atk_industroyer(kind, o, assign["gen_loss"])
        out[name] = (kind, o)
    return out


def evaluate_point(claim: Claim, assign: Dict[str, float], seeds: Sequence[int],
                   n_workers: int = 1) -> Dict[str, Any]:
    """Run every arm of ``claim`` over ``seeds`` at the parameter assignment ``assign`` and
    judge the claim per seed. Returns the point record (JSON-safe)."""
    arms = _apply_point(claim, claim.arms(), assign)
    raw = _arm_metrics(arms, seeds, n_workers)
    n = len(seeds)
    ok, mg = claim.judge(raw, n)
    vals = [m for m in mg if m is not None]
    stats = aggregate(vals) if len(vals) >= 2 else None
    # Mean of every metric per arm (for the sentinel check), seed-order stable.
    means = {a: {k: (sum(v) / len(v)) for k, v in m.items()} for a, m in raw.items()}
    rec: Dict[str, Any] = {
        "assign": dict(sorted(assign.items())),
        "n_seeds": n,
        "ok_frac": sum(ok) / n,
        "margin_mean": None if not vals else sum(vals) / len(vals),
        "margin_ci_low": None if stats is None or not math.isfinite(stats.ci_low) else stats.ci_low,
        "margin_ci_high": None if stats is None or not math.isfinite(stats.ci_high) else stats.ci_high,
        "n_margin_defined": len(vals),
        "arm_means": means,
    }
    return rec


def _sentinel_moved(points: List[Dict[str, Any]], keys: Sequence[str]) -> Tuple[bool, str]:
    moved: List[str] = []
    for key in keys:
        vals = [p["arm_means"][a][key] for p in points for a in p["arm_means"]
                if key in p["arm_means"][a]]
        if not vals:
            continue
        per_arm = {}
        for p in points:
            for a, m in p["arm_means"].items():
                if key in m:
                    per_arm.setdefault(a, []).append(m[key])
        if any((max(v) - min(v)) > 1e-12 for v in per_arm.values()):
            moved.append(key)
    return bool(moved), ",".join(moved) if moved else "none of " + ",".join(keys)


def sweep_cell(claim: Claim, pkey: str, seeds: Sequence[int], n_workers: int = 1) -> Dict[str, Any]:
    """One claim x parameter cell: 5 grid points, status by the stated rules."""
    if pkey == "attacker":
        par = claim.attacker
        assert par is not None
        grid, nominal, sent = par.grid, par.nominal, None
        assign_of = lambda v: {"attacker": v}                      # noqa: E731
        sent_keys = ("hndl.recoverable_secret_bits",) if claim.cid == "C1_hndl" else (
            ("kpi.n_attack_action_msgs", "eens_kwh") if claim.cid.startswith(("C2", "C3", "C4")) else ("nadir_hz",))
        meta = {"label": par.label, "unit": par.unit, "justification": par.justification}
    else:
        if pkey not in claim.applicable:
            return {"status": "NOT APPLICABLE",
                    "reason": claim.na_reason.get(pkey, "parameter does not enter this claim")}
        par = PARAMS[pkey]
        grid, nominal = par.grid, par.nominal
        assign_of = lambda v, k=pkey: {k: v}                        # noqa: E731
        sent_keys = SENTINEL[pkey]
        meta = {"label": par.label, "unit": par.unit, "justification": par.justification}
    points = [evaluate_point(claim, assign_of(v), seeds, n_workers) for v in grid]
    for v, p in zip(grid, points):
        p["value"] = v
    moved, moved_what = _sentinel_moved(points, sent_keys)
    ok = [p["ok_frac"] == 1.0 for p in points]
    cell: Dict[str, Any] = {"param": meta, "grid": list(grid), "nominal": nominal,
                            "sentinel": list(sent_keys), "sentinel_moved": moved_what,
                            "points": points}
    nom_idx = min(range(len(grid)), key=lambda i: abs(grid[i] - nominal))
    if not moved:
        cell["status"] = "INERT"
        cell["reason"] = f"sentinel {moved_what} did not vary across the grid"
        return cell
    if all(ok):
        cell["status"] = "HOLDS"
        return cell
    if not ok[nom_idx]:
        cell["status"] = "FAILS AT NOMINAL"
        cell["holds_at"] = [grid[i] for i in range(len(grid)) if ok[i]]
        cell["fails_at"] = [grid[i] for i in range(len(grid)) if not ok[i]]
        cell["flip_point"] = nom_idx
        return cell
    cell["status"] = "FLIPS"
    flips = []
    for step in (+1, -1):     # away from nominal in each direction
        i = nom_idx
        while 0 <= i + step < len(grid) and ok[i + step]:
            i += step
        if 0 <= i + step < len(grid):
            flips.append({"last_holding": grid[i], "first_failing": grid[i + step],
                          "index": i + step})
    cell["flips"] = flips
    cell["fails_at"] = [grid[i] for i in range(len(grid)) if not ok[i]]
    return cell


def corner_cell(claim: Claim, seeds: Sequence[int], n_workers: int = 1) -> Dict[str, Any]:
    if claim.corner is None:
        return {"status": "NOT APPLICABLE", "reason": claim.corner_note}
    (k1, v1), (k2, v2) = claim.corner
    assign = {k1: v1, k2: v2}
    p = evaluate_point(claim, assign, seeds, n_workers)
    p["value"] = None
    return {"status": "HOLDS" if p["ok_frac"] == 1.0 else "FAILS", "assign": dict(sorted(assign.items())),
            "point": p}


def run_job(job: Tuple[str, str], seeds: Sequence[int], n_workers: int = 1) -> Dict[str, Any]:
    """One (claim id, parameter key or 'corner') job; module-level so a pool can run it."""
    cid, pkey = job
    claim = CLAIMS[cid]
    return corner_cell(claim, seeds, n_workers) if pkey == "corner" else sweep_cell(
        claim, pkey, seeds, n_workers)


PARAM_ORDER = ("attacker", "qkd_distance_km", "fiber_loss_db_km", "detector_eff",
               "link_jitter_scale", "inertia_scale")


def jobs() -> List[Tuple[str, str]]:
    return [(cid, p) for cid in CLAIMS for p in PARAM_ORDER + ("corner",)]


__all__ = ["CLAIMS", "PARAMS", "DEFAULT_SEEDS", "extract", "evaluate_point", "sweep_cell",
           "corner_cell", "run_job", "jobs", "PARAM_ORDER"]
