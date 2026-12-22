"""Independent reference implementation of the GLLP key rate (no-decoy and decoy).

Used ONLY as a reference to validate QuAM's QKD models. It deliberately imports
nothing from ``quam.quantum`` (own binary entropy, own transmittance) so that the
comparison stays independent.

Sources (user-approved, 2026-11-23):
  * Lo, Ma, Chen, PRL 94, 230504 (2005), arXiv quant-ph/0411004 (Eq. 11, Eq. 12).
  * Ma, Qi, Zhao, Lo, PRA 72, 012326 (2005), arXiv quant-ph/0503005, Table 1 (GYS row).

Honesty note: the papers were NOT readable offline in this build. The equations
below are transcribed from the standard GLLP / decoy form as used in those papers;
their correctness is checked only by reproducing the published distances (see
tests/test_validation_qkd.py).

Model (per emitted pulse, asymptotic, sifting factor ``q``)::

    eta       = eta_bob * 10^(-alpha L / 10)
    Y1        = Y0 + eta - Y0 eta
    Q_mu      = Y0 + 1 - exp(-eta mu)
    E_mu      = [e0 Y0 + e_det (1 - exp(-eta mu))] / Q_mu
    e1        = (e0 Y0 + e_det eta) / Y1
    Eq. 11 (decoy, infinite decoy states):
        R = q { -Q_mu f H2(E_mu) + Q_1 [1 - H2(e1)] },   Q_1 = Y1 mu exp(-mu)
    Eq. 12 (GLLP, no decoy):
        R = q { -Q_mu f H2(E_mu) + Q_mu (1 - D) [1 - H2(E_mu / (1 - D))] },
        D = (1 - exp(-mu) - mu exp(-mu)) / Q_mu   (tagged multi-photon fraction)

``e0 = 1/2`` (random background error) is the standard convention, not a value
a measured value. ``q`` is a pure prefactor: it scales the rate but cannot
move a zero crossing, so it does not change any maximum distance.
"""
from __future__ import annotations

import math
from dataclasses import dataclass


def h2(x: float) -> float:
    """Binary entropy in bits (0 at the endpoints)."""
    if x <= 0.0 or x >= 1.0:
        return 0.0
    return -(x * math.log2(x) + (1.0 - x) * math.log2(1.0 - x))


@dataclass(frozen=True)
class GYSParams:
    """GYS experiment row of Ma-Qi-Zhao-Lo Table 1."""

    alpha_db_per_km: float = 0.21     # fibre loss, 1550 nm
    e_det: float = 0.033              # detector error rate (3.3 %)
    y0: float = 1.7e-6                # background (dark) yield
    eta_bob: float = 0.045            # Bob's total detection efficiency
    e0: float = 0.5                   # background error rate (GLLP convention)
    f: float = 1.22                   # error-correction efficiency (f=1 also reported)
    q: float = 0.5                    # sifting factor (1/2 BB84, 1 efficient BB84)


GYS = GYSParams()


def eta_total(distance_km: float, p: GYSParams = GYS) -> float:
    return p.eta_bob * 10.0 ** (-p.alpha_db_per_km * distance_km / 10.0)


def gain_mu(distance_km: float, mu: float, p: GYSParams = GYS) -> float:
    """Overall gain Q_mu = Y0 + 1 - exp(-eta mu)."""
    return p.y0 + 1.0 - math.exp(-eta_total(distance_km, p) * mu)


def qber_mu(distance_km: float, mu: float, p: GYSParams = GYS) -> float:
    eta = eta_total(distance_km, p)
    return (p.e0 * p.y0 + p.e_det * (1.0 - math.exp(-eta * mu))) / gain_mu(distance_km, mu, p)


def y1(distance_km: float, p: GYSParams = GYS) -> float:
    eta = eta_total(distance_km, p)
    return p.y0 + eta - p.y0 * eta


def e1(distance_km: float, p: GYSParams = GYS) -> float:
    eta = eta_total(distance_km, p)
    return (p.e0 * p.y0 + p.e_det * eta) / y1(distance_km, p)


def rate_decoy(distance_km: float, mu: float, p: GYSParams = GYS) -> float:
    """Eq. 11, infinite decoy states. Secret bits per emitted pulse (may be < 0)."""
    qmu = gain_mu(distance_km, mu, p)
    emu = qber_mu(distance_km, mu, p)
    q1 = y1(distance_km, p) * mu * math.exp(-mu)
    return p.q * (-qmu * p.f * h2(emu) + q1 * (1.0 - h2(e1(distance_km, p))))


def rate_nodecoy(distance_km: float, mu: float, p: GYSParams = GYS) -> float:
    """Eq. 12, GLLP without decoy states. Secret bits per emitted pulse (may be < 0)."""
    qmu = gain_mu(distance_km, mu, p)
    emu = qber_mu(distance_km, mu, p)
    p_multi = 1.0 - math.exp(-mu) - mu * math.exp(-mu)
    delta = min(1.0, p_multi / qmu)
    if delta >= 1.0:
        return -p.q * qmu * p.f * h2(emu)
    return p.q * (-qmu * p.f * h2(emu)
                  + qmu * (1.0 - delta) * (1.0 - h2(min(0.5, emu / (1.0 - delta)))))


def mu_grid(n_log: int = 600, mu_min: float = 1e-5, mu_max: float = 2.0):
    """Deterministic log-spaced mu grid used for the per-distance optimisation."""
    r = (mu_max / mu_min) ** (1.0 / (n_log - 1))
    return [mu_min * r ** i for i in range(n_log)]


_GRID = mu_grid()


def optimise_mu(rate_fn, distance_km: float, p: GYSParams = GYS, grid=None):
    """Return (best_rate, best_mu): log-grid scan then golden-section refinement."""
    G = _GRID if grid is None else grid
    vals = [rate_fn(distance_km, m, p) for m in G]
    i = max(range(len(vals)), key=lambda k: vals[k])
    lo = G[max(0, i - 1)]
    hi = G[min(len(G) - 1, i + 1)]
    g = (math.sqrt(5.0) - 1.0) / 2.0
    a, b = math.log(lo), math.log(hi)
    c, d = b - g * (b - a), a + g * (b - a)
    fc, fd = rate_fn(distance_km, math.exp(c), p), rate_fn(distance_km, math.exp(d), p)
    for _ in range(60):
        if fc > fd:
            b, d, fd = d, c, fc
            c = b - g * (b - a)
            fc = rate_fn(distance_km, math.exp(c), p)
        else:
            a, c, fc = c, d, fd
            d = a + g * (b - a)
            fd = rate_fn(distance_km, math.exp(d), p)
    m = math.exp((a + b) / 2.0)
    r = rate_fn(distance_km, m, p)
    if vals[i] > r:      # grid point beats the refinement (flat / edge case)
        return vals[i], G[i]
    return r, m


def max_distance(rate_fn, p: GYSParams = GYS, l_max: float = 400.0,
                 step_km: float = 0.5, tol_km: float = 1e-4, grid=None) -> float:
    """Largest L with max-over-mu rate > 0 (scan, then bisect the last sign change)."""
    last_pos = None
    L = 0.0
    while L <= l_max:
        if optimise_mu(rate_fn, L, p, grid)[0] > 0.0:
            last_pos = L
        L += step_km
    if last_pos is None:
        return 0.0
    lo, hi = last_pos, last_pos + step_km
    while hi - lo > tol_km:
        mid = 0.5 * (lo + hi)
        if optimise_mu(rate_fn, mid, p, grid)[0] > 0.0:
            lo = mid
        else:
            hi = mid
    return lo


def upper_bound_distance(p: GYSParams = GYS, target: float = 0.25) -> float:
    """BB84 upper-bound distance: where the single-photon error e1 reaches 1/4.

    Closed form (Y0, eta << 1): eta = (e0 - target) Y0 / (target - e_det) ... solved
    by bisection on the exact e1(L), which is monotone increasing in L.
    """
    lo, hi = 0.0, 1000.0
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if e1(mid, p) < target:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def mu_opt_decoy(distance_km: float, p: GYSParams = GYS) -> float:
    return optimise_mu(rate_decoy, distance_km, p)[1]


def rate_nodecoy_variant(distance_km: float, mu: float, p: GYSParams = GYS,
                         f: float = 1.0, q: float = 1.0) -> float:
    """Diagnostic only: Eq. 12 as printed (Lo-Ma-Chen text).

    S = q Q_mu { -f H2(E_mu) + Omega [1 - H2(E_mu / Omega)] }, 1 - Omega = p_multi / Q_mu.
    ``f = 1, q = 1`` is exactly the printed form; the other settings are the diagnostic variants.
    Uses Y_n = eta_n + Y0 per the supplied text (the reference default uses Y0 + eta - Y0 eta).
    """
    eta = eta_total(distance_km, p)
    qmu = gain_mu(distance_km, mu, p)
    emu = qber_mu(distance_km, mu, p)
    p_multi = 1.0 - (1.0 + mu) * math.exp(-mu)
    omega = 1.0 - p_multi / qmu
    if omega <= 0.0:
        return -q * qmu * f * h2(emu)
    return q * qmu * (-f * h2(emu) + omega * (1.0 - h2(min(0.5, emu / omega))))
