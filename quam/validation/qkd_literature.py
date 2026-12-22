"""Literature comparison data and predictions for the QKD validation.

Experimental numbers are copied from the published papers listed below (arXiv full texts).
Nothing here is fetched at run time. Rule: a comparison with an experiment may use only inputs that the source paper
itself reports. No assumed or fitted inputs. For that reason no prediction is made for the
Rosenberg et al. experiment (it does not report fibre or receiver optical loss).

Sources:
  * Peng et al., Phys. Rev. Lett. 98, 010505 (2007), arXiv quant-ph/0607129, Table 1 and
    the Fig. 2(b) caption (printed total attenuation).
  * Xu, Ma, Zhang, Lo, Pan, Rev. Mod. Phys. 92, 025002 (2020), arXiv 1903.09051, Eq. (20)
    (no-decoy GLLP), Eq. (40) and (41) (decoy), Sec. IV.1.1 ("typically below 30 km").
"""
from __future__ import annotations

import math
from typing import Any, Dict

from quam.validation import qkd_reference as ref

# --------------------------------------------------------------------------- RMP Eq. (20)

def rmp_eq20_rate_per_pulse(L: float, mu: float, p: ref.GYSParams = ref.GYS, f: float = 1.0) -> float:
    """Xu et al. RMP Eq. (20): r = -f H(E) + (1 - Delta)[1 - H(e_p)] per DETECTED bit, times Q_mu.

    Delta = p_multi / Q_mu, e_p = E / (1 - Delta) (bound on the phase error of the good bits),
    E the total QBER. Returns secret bits per emitted pulse (no sifting prefactor).
    """
    qmu = ref.gain_mu(L, mu, p)
    emu = ref.qber_mu(L, mu, p)
    p_multi = 1.0 - (1.0 + mu) * math.exp(-mu)
    delta = p_multi / qmu
    if delta >= 1.0:
        return -qmu * f * ref.h2(emu)
    ep = min(0.5, emu / (1.0 - delta))
    return qmu * (-f * ref.h2(emu) + (1.0 - delta) * (1.0 - ref.h2(ep)))


# --------------------------------------------------------------------------- Peng 2007

PENG = {
    "citation": "Peng et al., PRL 98, 010505 (2007), arXiv quant-ph/0607129, Table 1",
    "rate_hz": 2.5e6, "mu_signal": 0.6, "mu_decoy": 0.2,
    "runs": [
        {"L_km": 75.774, "E_sig": 0.03231, "E_dec": 0.09039, "S_sig": 2.076e-4,
         "S_dec": 7.534e-5, "S_0": 9.174e-6, "R_pulse": 1.143e-5, "R_E_hz": 11.668, "R_T_hz": 46.167,
         "attenuation_db_printed": 34.8},
        {"L_km": 102.714, "E_sig": 0.03580, "E_dec": 0.09098, "S_sig": 1.262e-4,
         "S_dec": 4.611e-5, "S_0": 6.711e-6, "R_pulse": 6.706e-6, "R_E_hz": 8.090, "R_T_hz": 29.427,
         "attenuation_db_printed": 37.0},
    ],
    "attenuation_source": ("Peng et al. Fig. 2(b) caption: \"including channel losses, all the insertion "
                           "losses of components, detector efficiencies etc.\""),
}


def peng_predictions() -> Dict[str, Any]:
    """Decoy-gain check on the two Peng runs, using only inputs the paper reports.

    The measured signal gain S_sig and the measured vacuum yield S_0 are inputs. The total
    transmittance eta follows from the signal gain, S_sig = S_0 + 1 - exp(-eta mu_signal), and the
    predicted decoy gain is S_0 + 1 - exp(-eta mu_decoy). The measured decoy gain is the
    comparison value.

    This tests the Poissonian-source gain formula Q_mu = Y0 + 1 - exp(-eta mu) only. It does NOT
    test link loss, QBER or key rate. The printed attenuation equals the value back-computed
    from the signal gain to the printed precision, so it may have been derived from the count
    rates and is NOT used as independent validation.
    """
    mu_s, mu_d = PENG["mu_signal"], PENG["mu_decoy"]
    runs = []
    for r in PENG["runs"]:
        eta = -math.log(1.0 - (r["S_sig"] - r["S_0"])) / mu_s
        pred = r["S_0"] + 1.0 - math.exp(-eta * mu_d)
        runs.append({
            "L_km": r["L_km"], "eta": eta,
            "signal_gain_meas": r["S_sig"], "vacuum_yield_meas": r["S_0"],
            "decoy_gain_pred": pred, "decoy_gain_meas": r["S_dec"],
            "decoy_gain_ratio": pred / r["S_dec"],
            "attenuation_db_from_signal": -10.0 * math.log10(eta),
            "attenuation_db_printed": r["attenuation_db_printed"],
        })
    return {"attenuation_source": PENG["attenuation_source"], "runs": runs}
