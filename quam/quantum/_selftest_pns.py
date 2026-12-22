"""Self-test for the physical PNS secure-key model.

Pure math (imports :mod:`quam.quantum.pns` + the analytic entropy helpers), so it
runs in the analytic interpreter as part of the regression suite
without spawning a worker. Validates that the physical photon-number-splitting
model that REPLACED the flat ``_PNS_KEY_FRACTION = 0.15`` produces the E7 paper
claim as a MEASURED consequence of the physics, not an annotation:

  1. **SARG04 is PNS-robust** -- at every distance its no-decoy secure fraction
     exceeds BB84's (SARG04 protects the two-photon yield; BB84 discards it).
  2. **BB84 collapses at distance** -- BB84's no-decoy secure fraction is
     monotonically non-increasing in distance and hits ZERO at a critical
     distance, WHILE SARG04's stays well above zero there (the headline E7).
  3. **Decoy restores BB84** (E1: a REAL countermeasure, not a boolean
     multiplier) -- with decoy on, BB84's fraction stays high across all
     distances (>> its no-decoy value where that has collapsed).
  4. **Photon-statistics dependence** -- a larger mean photon number mu (more
     multi-photon pulses) lowers the no-decoy secure fraction / collapses it
     sooner (the actual PNS vulnerability).
  5. **Not a flat constant** -- the factor VARIES with protocol, distance, mu and
     decoy (it is not 0.15 everywhere); all values lie in [0, 1].
  6. **Provider integration** -- :class:`~quam.threats.quantum_channel.
     QuantumChannelAttackProvider` with ``attack="pns"`` applies exactly this
     physical factor to ``world.quantum.link_key_rate_bps``: a long-distance BB84
     link's secure rate collapses while a SARG04 link retains most of it, decoy
     restores BB84, and the explicit ``pns_key_fraction`` escape hatch still pins
     a flat fraction (proving the default path is the physical model, not 0.15).

Run:  python3 -m quam.quantum._selftest_pns
"""
from __future__ import annotations

import random
from typing import Dict, List, Tuple

from quam.quantum.pns import channel_transmittance, pns_key_fraction

# Distances (km) spanning short-link (PNS barely bites) through the BB84 no-decoy
# collapse knee (~65 km at mu=0.1) to long-haul.
_DIST_KM = (0.0, 10.0, 25.0, 50.0, 65.0, 80.0, 100.0)
_MU = 0.1
_E_DET = 0.017            # the healthy floor measured on the live BB84 link
_LONG_KM = 65.0          # where BB84 no-decoy has collapsed at mu=0.1


def _factor_table(mu: float, e_det: float) -> List[Tuple[float, float, float, float, float]]:
    rows = []
    for km in _DIST_KM:
        eta = channel_transmittance(km)
        rows.append((
            km,
            pns_key_fraction("bb84", mu, eta, e_det, decoy=False),
            pns_key_fraction("sarg04", mu, eta, e_det, decoy=False),
            pns_key_fraction("bb84", mu, eta, e_det, decoy=True),
            pns_key_fraction("sarg04", mu, eta, e_det, decoy=True),
        ))
    return rows


def _check_model() -> List[Tuple[float, float, float, float, float]]:
    rows = _factor_table(_MU, _E_DET)

    # (5) all in [0,1].
    for km, bnd, snd, bd, sd in rows:
        for name, v in (("bb84_nd", bnd), ("sarg_nd", snd), ("bb84_dec", bd), ("sarg_dec", sd)):
            assert 0.0 <= v <= 1.0, f"{name}@{km}km out of [0,1]: {v}"

    # (1) SARG04 no-decoy >= BB84 no-decoy at every distance, strictly so once PNS bites.
    for km, bnd, snd, bd, sd in rows:
        assert snd >= bnd - 1e-12, f"SARG04 no-decoy {snd:.4f} < BB84 {bnd:.4f} at {km}km"
    assert any(snd > bnd + 0.05 for _, bnd, snd, _, _ in rows), \
        "SARG04 never materially beats BB84 -- PNS-robustness not modelled"

    # (2) BB84 no-decoy monotonically non-increasing in distance, and collapses to 0
    #     at long distance while SARG04 stays well above 0.
    bnd_series = [bnd for _, bnd, _, _, _ in rows]
    assert all(bnd_series[i + 1] <= bnd_series[i] + 1e-12 for i in range(len(bnd_series) - 1)), \
        f"BB84 no-decoy not monotone in distance: {bnd_series}"
    long_row = next(r for r in rows if r[0] == _LONG_KM)
    _, bnd_long, snd_long, bd_long, _ = long_row
    assert bnd_long == 0.0, f"BB84 no-decoy did not collapse to 0 at {_LONG_KM}km: {bnd_long}"
    assert snd_long > 0.5, f"SARG04 no-decoy collapsed too at {_LONG_KM}km: {snd_long}"

    # (3) decoy restores BB84 at the distance where no-decoy has collapsed.
    assert bd_long > 0.5, f"decoy did not restore BB84 at {_LONG_KM}km: {bd_long}"
    assert bd_long > bnd_long + 0.5, \
        f"decoy ({bd_long:.4f}) not >> no-decoy ({bnd_long:.4f}) at {_LONG_KM}km"

    # (5, cont.) not a flat constant.
    distinct = {round(bnd, 4) for _, bnd, _, _, _ in rows}
    assert len(distinct) >= 3, f"BB84 no-decoy factor barely varies (flat?): {sorted(distinct)}"
    return rows


def _check_mu_dependence() -> Tuple[float, float]:
    """Higher mu (more multi-photon) -> lower BB84 no-decoy secure fraction."""
    eta = channel_transmittance(25.0)
    low = pns_key_fraction("bb84", 0.1, eta, _E_DET, decoy=False)
    high = pns_key_fraction("bb84", 0.5, eta, _E_DET, decoy=False)
    assert high < low - 1e-6, f"mu-dependence wrong: mu=0.1 {low:.4f}, mu=0.5 {high:.4f}"
    return low, high


def _check_provider() -> Dict[str, float]:
    """The threats provider applies the physical factor (not the flat 0.15)."""
    from quam.core import SimClock, WorldState
    from quam.threats.quantum_channel import QuantumChannelAttackProvider

    class _Sc:
        def __init__(self, params):
            self.params = params

    def run(protocol: str, decoy: bool, override=None, dist=_LONG_KM,
            rate=1000.0, qber=_E_DET) -> float:
        atk = {"attack": "pns", "protocol": protocol, "decoy_state": decoy}
        if override is not None:
            atk["pns_key_fraction"] = override
        prov = QuantumChannelAttackProvider()
        prov.setup(_Sc({"quantum_channel_attack": atk,
                        "quantum_link_distance_km": dist}), random.Random(0))
        w = WorldState(clock=SimClock(t_s=0.0, step_s=1.0))
        w.quantum.link_qber = {"mg0-mg1": qber}
        w.quantum.link_key_rate_bps = {"mg0-mg1": rate}
        w.quantum.link_fidelity = {"mg0-mg1": 0.99}
        prov.step(w)
        return w.quantum.link_key_rate_bps["mg0-mg1"]

    r_bb84 = run("bb84", False)
    r_sarg = run("sarg04", False)
    r_bb84_decoy = run("bb84", True)
    r_flat = run("bb84", False, override=0.15)

    assert r_bb84 < r_sarg - 1.0, f"provider: BB84 {r_bb84} not below SARG04 {r_sarg} under PNS"
    assert r_bb84 == 0.0, f"provider: BB84 no-decoy rate did not collapse at {_LONG_KM}km: {r_bb84}"
    assert r_bb84_decoy > 500.0, f"provider: decoy did not restore BB84: {r_bb84_decoy}"
    # The physical default must NOT be the old flat 0.15*rate=150 (proves it is gone).
    assert abs(r_bb84_decoy - 150.0) > 1.0, "physical BB84-decoy rate coincides with flat 0.15"
    assert abs(r_flat - 150.0) < 1e-9, f"explicit override escape hatch broken: {r_flat}"
    return {"bb84": r_bb84, "sarg04": r_sarg, "bb84_decoy": r_bb84_decoy, "flat_override": r_flat}


def main() -> int:
    rows = _check_model()
    mu_low, mu_high = _check_mu_dependence()
    prov = _check_provider()

    long_row = next(r for r in rows if r[0] == _LONG_KM)
    print(f"[model] secure-fraction curve (mu={_MU}, e_det={_E_DET}), km -> "
          f"(bb84_nd, sarg_nd, bb84_dec):")
    for km, bnd, snd, bd, _ in rows:
        print(f"          {km:>5.0f} km: {bnd:.4f}  {snd:.4f}  {bd:.4f}")
    print(f"[E7] at {_LONG_KM:.0f} km: BB84 no-decoy COLLAPSES to {long_row[1]:.4f} while "
          f"SARG04 retains {long_row[2]:.4f}; decoy restores BB84 to {long_row[3]:.4f}")
    print(f"[mu] BB84 no-decoy @25km: mu=0.1 -> {mu_low:.4f}, mu=0.5 -> {mu_high:.4f} "
          f"(more multi-photon collapses it)")
    print(f"[provider] @{_LONG_KM:.0f}km base 1000 b/s: BB84={prov['bb84']:.1f}  "
          f"SARG04={prov['sarg04']:.1f}  BB84+decoy={prov['bb84_decoy']:.1f}  "
          f"flat-override={prov['flat_override']:.1f} (physical default != flat 0.15)")
    print("PNS (physical secure-fraction, protocol/mu/distance/decoy dependent) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
