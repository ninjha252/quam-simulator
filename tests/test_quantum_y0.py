"""Opt-in Y0 (dark-count) term: default paths byte-identical to the pre-change golden values,
enabled path gives a finite cutoff and is continuous as Y0 -> 0."""
from __future__ import annotations

from quam.quantum.analytic import QKDLinkParameters
from quam.quantum.pns import pns_key_fraction, pns_secure_fraction

_CASES = [("bb84", 0.1, 0.5, 0.02, False), ("bb84", 0.1, 0.01, 0.02, False),
          ("bb84", 0.5, 0.0045, 0.033, True), ("sarg04", 0.1, 0.05, 0.03, False),
          ("sarg04", 0.3, 0.02, 0.05, True), ("bb84", 0.1, 0.3, 0.0, True)]
# Recorded from the code BEFORE the y0 change (float.hex).
_GOLDEN_SECURE = ["0x1.39680b04d28c7p-1", "0x0.0p+0", "0x1.e659d921dff7ap-3",
                  "0x1.1c3a6e1689272p-1", "0x1.6c079cf0415bep-2", "0x1.d642ba4278276p-1"]
_GOLDEN_KEY = ["0x1.c346d32de053ap-1", "0x0.0p+0", "0x1.bbaedd326894fp-2",
               "0x1.e9f3e6dc1d13bp-1", "0x1.dd400642b7ddep-1", "0x1.d642ba432c5b9p-1"]


def test_default_path_byte_identical():
    assert [pns_secure_fraction(*c).hex() for c in _CASES] == _GOLDEN_SECURE
    assert [pns_key_fraction(*c).hex() for c in _CASES] == _GOLDEN_KEY
    assert [pns_secure_fraction(*c, y0=0.0).hex() for c in _CASES] == _GOLDEN_SECURE


def test_analytic_default_qber_unchanged():
    lp = QKDLinkParameters(distance_km=80.0)
    assert lp.background_yield_y0 == 0.0
    assert lp.effective_qber(0.033) == 0.033


def test_analytic_y0_qber_distance_dependent():
    q = [QKDLinkParameters(distance_km=d, fiber_loss_db_per_km=0.21, detector_efficiency=0.045,
                           background_yield_y0=1.7e-6).effective_qber(0.033) for d in (0, 50, 100, 150, 200)]
    assert all(b > a for a, b in zip(q, q[1:])) and q[0] < 0.034 and q[-1] > 0.2


def test_y0_continuity_and_finite_cutoff():
    for dec in (True, False):
        a = pns_secure_fraction("bb84", 0.2, 0.05, 0.033, dec)
        b = pns_secure_fraction("bb84", 0.2, 0.05, 0.033, dec, y0=1e-30)
        assert abs(a - b) < 1e-9
    eta0 = 0.045
    far = pns_secure_fraction("bb84", 0.5, eta0 * 10 ** (-0.21 * 200 / 10), 0.033, True, f=1.22, y0=1.7e-6)
    near = pns_secure_fraction("bb84", 0.5, eta0 * 10 ** (-0.21 * 20 / 10), 0.033, True, f=1.22, y0=1.7e-6)
    assert far == 0.0 and near > 0.1
