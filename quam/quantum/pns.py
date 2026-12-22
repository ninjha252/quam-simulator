"""Physical photon-number-splitting (PNS) secure-key model.

Replaces the flat, protocol- and distance-INDEPENDENT ``_PNS_KEY_FRACTION = 0.15``
severity constant in :mod:`quam.threats.quantum_channel` with a physical model
grounded in the source's PHOTON STATISTICS and the QKD PROTOCOL. Pure math (only
:mod:`math` + the shared entropy/secret-fraction helpers in
:mod:`quam.quantum.analytic`), so it imports in either interpreter and unit-tests
offline; it never touches SeQUeNCe.

Why the flat 0.15 was wrong physics:

  * PNS attacks the MULTI-PHOTON pulses of a weak-coherent source: Eve splits a
    photon off every pulse with n>=2, learns those key bits for free, and forwards
    the rest so the link looks healthy (raw rate + QBER unchanged). What PNS
    actually destroys is the SECURE fraction, and that loss is **distance- and
    photon-statistics-dependent**, not a flat cap: as the channel transmittance
    ``eta`` falls, the surviving single-photon gain shrinks toward the (fixed)
    multi-photon fraction, and the no-decoy secure fraction collapses to zero at a
    critical distance (~65 km at mu=0.1). A flat 0.15 matches that curve at NO
    distance.
  * It is also **protocol-dependent**: SARG04 (and COW) protect the TWO-photon
    contribution against PNS -- Eve holding a 2-photon copy still cannot
    deterministically read a SARG04 bit -- so they retain secure key where BB84
    (which must discard every n>=2 pulse) starves. This is exactly the E7 claim.
  * **Decoy states** turn PNS from a lower-bound guess into a measurement: by
    monitoring the yield of decoy pulses Alice/Bob estimate the TRUE single-photon
    (and, for SARG04, two-photon) yield directly, restoring the secure rate. Here
    that is the ``decoy`` argument: it switches the single-photon secure gain from
    the pessimistic ``Q_mu - p_multi`` lower bound to the measured ``p_1 * eta``.

Model / citations:

  * GLLP secure fraction: Gottesman, Lo, Lutkenhaus, Preskill, *Quant. Inf.
    Comput.* 4:325 (2004). Secure key per SIFTED bit
    ``r = [ Q_1 (1 - h2(e_1)) - Q_mu f h2(E_mu) ] / Q_mu`` with ``Q_mu = 1 -
    e^{-mu eta}`` the overall gain, ``Q_1`` the (protocol/decoy-dependent) secure
    single-photon gain, ``f = 1.16`` the reconciliation efficiency (reused from
    :func:`quam.quantum.analytic.secret_fraction_bb84`).
  * Decoy states: Lo, Ma, Chen, *PRL* 94:230504 (2005); Wang, *PRL* 94:230503
    (2005).
  * SARG04 PNS-robustness (two-photon secure yield): Scarani, Acin, Ribordy,
    Gisin, *PRL* 92:057901 (2004); Branciard, Gisin, Kraus, Scarani, *PRA*
    72:032301 (2005); Fung, Tamaki, Lo, *PRA* 73:012337 (2006).

PROJECT-OWN modelling choices (honestly flagged, as ``kak_math.QBER_eff`` /
the MadIoT/Aurora magnitudes are): the phase error is approximated by the
detected QBER (``e_1 = e_det``), and SARG04's advantage is modelled as
"the two-photon pulses are secure" (only n>=3 pulses are fully compromised),
the standard qualitative result; the exact SARG04 two-photon secure fraction
is a tighter, protocol-specific bound in the cited work.
"""
from __future__ import annotations

import math
from typing import Sequence

from quam.quantum.analytic import QKDLinkParameters, clamp, h2, secret_fraction_bb84

# Reconciliation efficiency -- the SAME constant secret_fraction_bb84 uses, so the
# healthy (no-PNS) normaliser and the PNS numerator are computed consistently.
DEFAULT_RECONCILIATION_EFFICIENCY: float = 1.16

# Protocols whose sifting protects the two-photon contribution against PNS, so
# only n>=3 pulses are fully compromised (BB84 loses every n>=2 pulse).
PNS_ROBUST_PROTOCOLS = frozenset({"sarg04", "cow"})


def channel_transmittance(distance_km: float,
                          fiber_loss_db_per_km: float | None = None) -> float:
    """Fibre transmittance ``eta = 10^(-alpha L / 10)`` for a ``distance_km`` link.

    ``fiber_loss_db_per_km`` defaults to the project's own
    ``QKDLinkParameters().fiber_loss_db_per_km`` (0.2 dB/km), reused (not
    re-derived) so this model and the analytic backend share one constant.
    """
    if fiber_loss_db_per_km is None:
        fiber_loss_db_per_km = QKDLinkParameters().fiber_loss_db_per_km
    return 10.0 ** (-float(fiber_loss_db_per_km) * float(distance_km) / 10.0)


def _poisson(mu: float, nmax: int = 15) -> Sequence[float]:
    return [math.exp(-mu) * mu ** k / math.factorial(k) for k in range(nmax)]


def pns_secure_fraction(protocol: str, mu: float, eta: float, e_det: float,
                        decoy: bool,
                        f: float = DEFAULT_RECONCILIATION_EFFICIENCY,
                        y0: float = 0.0, e0: float = 0.5) -> float:
    """GLLP secure key per SIFTED bit under a PNS eavesdropper (see module docstring).

    ``y0`` (default 0.0 = off) is an OPT-IN background (dark-count) yield. When it is
    positive, :func:`_pns_secure_fraction_y0` is used instead (Lo-Ma-Chen PRL 94 230504
    yields ``Y_n = eta_n + Y0`` and errors ``e_n = (e_det eta_n + e0 Y0)/Y_n``); the
    default path below is unchanged, so every existing result is byte-identical.

    ``protocol`` is matched case-insensitively against :data:`PNS_ROBUST_PROTOCOLS`
    (SARG04/COW protect the two-photon yield); anything else is treated as BB84.
    Returns a value in ``[0, sf_healthy]`` where ``sf_healthy`` is the no-PNS
    secret fraction ``secret_fraction_bb84(e_det)``.
    """
    if y0 and float(y0) > 0.0:
        return _pns_secure_fraction_y0(protocol, mu, eta, e_det, decoy, f, float(y0), e0)
    mu = float(mu)
    eta = float(eta)
    e = clamp(float(e_det), 0.0, 0.5)
    q_mu = 1.0 - math.exp(-mu * eta)     # overall gain (dark counts negligible here)
    if q_mu <= 0.0:
        return 0.0
    p = _poisson(mu)
    p0, p1, p2 = p[0], p[1], p[2]
    robust = str(protocol).lower() in PNS_ROBUST_PROTOCOLS

    if decoy:
        # Decoy MEASURES the true secure yield directly (no pessimistic guess):
        # the single-photon gain p1*eta, plus (SARG04) the two-photon gain.
        q_secure = p1 * eta
        if robust:
            q_secure += p2 * (1.0 - (1.0 - eta) ** 2)
    else:
        p_multi = 1.0 - p0 - p1          # n >= 2
        p_ge3 = p_multi - p2             # n >= 3
        # BB84: assume Eve split every n>=2 pulse -> only single photons secure.
        # SARG04/COW: the two-photon pulses stay secure -> only n>=3 compromised.
        q_secure = max(0.0, q_mu - (p_ge3 if robust else p_multi))

    r = q_secure * (1.0 - h2(e)) - q_mu * f * h2(e)
    return max(0.0, r / q_mu)


def _pns_secure_fraction_y0(protocol: str, mu: float, eta: float, e_det: float,
                            decoy: bool, f: float, y0: float, e0: float) -> float:
    """Opt-in dark-count variant of :func:`pns_secure_fraction` (``y0 > 0``).

    Gain ``Q_mu = Y0 + 1 - exp(-mu eta)``, overall error ``E_mu = (e0 Y0 + e_det
    (1 - exp(-mu eta))) / Q_mu``, n-photon yield ``Y_n = eta_n + Y0`` with ``eta_n = 1 -
    (1 - eta)^n``, error ``e_n = (e_det eta_n + e0 Y0) / Y_n``. Decoy: secure gain
    ``p_1 Y_1 (1 - h2(e_1))`` (plus the two-photon term for SARG04/COW). No decoy: the
    GLLP secure gain ``Q_mu - p_multi`` with the overall error ``E_mu`` (equals e_det when
    Y0 -> 0, so the model is continuous with the default path). Same return convention.
    """
    mu = float(mu)
    eta = float(eta)
    e_det = clamp(float(e_det), 0.0, 0.5)
    one_minus = 1.0 - math.exp(-mu * eta)
    q_mu = y0 + one_minus
    if q_mu <= 0.0:
        return 0.0
    e_mu = clamp((e0 * y0 + e_det * one_minus) / q_mu, 0.0, 0.5)
    p = _poisson(mu)
    p0, p1, p2 = p[0], p[1], p[2]
    robust = str(protocol).lower() in PNS_ROBUST_PROTOCOLS

    def yn(n: int):
        eta_n = 1.0 - (1.0 - eta) ** n
        y_n = eta_n + y0
        return y_n, clamp((e_det * eta_n + e0 * y0) / y_n, 0.0, 0.5)

    if decoy:
        y1, e1 = yn(1)
        q_secure = p1 * y1 * (1.0 - h2(e1))
        if robust:
            y2, e2 = yn(2)
            q_secure += p2 * y2 * (1.0 - h2(e2))
    else:
        p_multi = 1.0 - p0 - p1
        p_ge3 = p_multi - p2
        q_secure = max(0.0, q_mu - (p_ge3 if robust else p_multi)) * (1.0 - h2(e_mu))

    r = q_secure - q_mu * f * h2(e_mu)
    return max(0.0, r / q_mu)


def pns_key_fraction(protocol: str, mu: float, eta: float, e_det: float,
                     decoy: bool,
                     f: float = DEFAULT_RECONCILIATION_EFFICIENCY,
                     y0: float = 0.0, e0: float = 0.5) -> float:
    """The fraction of the (already-secret) key RATE that survives PNS.

    The drop-in physical replacement for the flat 0.15 multiplier. It is the
    ratio of the PNS-aware GLLP secure fraction to the healthy (no-PNS) secret
    fraction ``secret_fraction_bb84(e_det)``, so it composes correctly with a
    ``link_key_rate_bps`` that ALREADY carries the healthy secret fraction (the
    analytic backend publishes exactly that), and it equals ~1 when PNS does no
    damage (short distance, or decoy on). Clamped to ``[0, 1]``.
    """
    healthy = secret_fraction_bb84(e_det, reconciliation_efficiency=f)
    if healthy <= 0.0:
        return 0.0
    return clamp(pns_secure_fraction(protocol, mu, eta, e_det, decoy, f, y0, e0) / healthy,
                 0.0, 1.0)


__all__ = [
    "PNS_ROBUST_PROTOCOLS",
    "DEFAULT_RECONCILIATION_EFFICIENCY",
    "channel_transmittance",
    "pns_secure_fraction",
    "pns_key_fraction",
]
