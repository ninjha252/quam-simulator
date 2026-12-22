"""Self-test for the WLS state estimator + stealthy-FDI construction (T0a).

Proves the honest core of the FDI threat:

  1. **Healthy estimate recovers truth.** With clean measurements z = H·θ_true the
     WLS estimate returns θ_true, residual ≈ 0, J ≈ 0, no bad data.
  2. **χ² catches a NAIVE (non-Hc) bias.** A random measurement bias raises J above
     the χ² threshold ⇒ detected. (The detector actually works.)
  3. **Stealthy FDI a = Hc is UNDETECTABLE (structural).** Adding a = H·c shifts the
     estimate by exactly c while the residual — and thus J — is UNCHANGED to
     numerical tolerance ⇒ NOT detected. This is the property (Liu et al. 2011)
     that makes the threat real and the quantum counter meaningful. It is
     structural (a ∈ range(H)), not a tuned magnitude: holds for any c.
  4. **Determinism.** Same inputs → identical estimate/residual/J.

Run:  python3 -m quam.power._selftest_estimator
"""

from __future__ import annotations

import numpy as np

from .estimator import WLSStateEstimator


def _make_est() -> WLSStateEstimator:
    # A small 4-bus ring + chord (bus0 = reference).
    buses = ["b0", "b1", "b2", "b3"]
    lines = [("b0", "b1"), ("b1", "b2"), ("b2", "b3"), ("b3", "b0"), ("b0", "b2")]
    return WLSStateEstimator(buses, lines, line_susceptance=10.0, sigma=0.02)


def _clean_z(est: WLSStateEstimator, theta_true: np.ndarray) -> np.ndarray:
    """Noise-free measurements for a known state: z = H θ_true."""
    return est.H @ theta_true


def main() -> int:
    est = _make_est()
    rng = np.random.default_rng(20260703)
    theta_true = np.array([0.10, -0.05, 0.07])[: est.n_state]

    # 1) Healthy: recover truth, r ≈ 0, J ≈ 0, no bad data.
    z = _clean_z(est, theta_true)
    x_hat, r, J = est.estimate(z)
    assert np.allclose(x_hat, theta_true, atol=1e-9), f"estimate != truth: {x_hat} vs {theta_true}"
    assert abs(J) < 1e-9, f"clean J not ~0: {J}"
    assert not est.is_bad_data(J), "clean measurements flagged as bad data"
    print(f"[1] healthy: x_hat==truth, J={J:.2e}, no bad data OK")

    # 2) Naive (non-Hc) bias -> J above threshold -> detected.
    z_naive = z.copy()
    z_naive += rng.normal(0.0, 0.5, size=z_naive.shape)  # large random bias, NOT in range(H)
    _, r_n, J_naive = est.estimate(z_naive)
    detected_naive = est.is_bad_data(J_naive)
    assert J_naive > est.chi2_threshold and detected_naive, (
        f"naive bias not detected: J={J_naive:.3f} thr={est.chi2_threshold:.3f}"
    )
    print(f"[2] naive bias: J={J_naive:.2f} > thr={est.chi2_threshold:.2f} -> DETECTED OK")

    # 3) Stealthy a = Hc: residual UNCHANGED, J UNCHANGED, estimate shifts by c, NOT detected.
    c = np.array([0.03, -0.02, 0.04])[: est.n_state]
    x0, r0, J0 = est.estimate(z)                 # baseline on clean z
    a = est.construct_stealthy_fdi(c)
    x1, r1, J1 = est.estimate(z + a)
    residual_unchanged = np.allclose(r1, r0, atol=1e-9)
    J_unchanged = abs(J1 - J0) < 1e-9
    estimate_shifted = np.allclose(x1 - x0, c, atol=1e-9)
    detected_stealth = est.is_bad_data(J1)
    assert residual_unchanged and J_unchanged, (
        f"stealthy FDI changed residual/J: dJ={J1-J0:.2e} dr={np.max(np.abs(r1-r0)):.2e}"
    )
    assert estimate_shifted, f"stealthy FDI did not shift estimate by c: {x1-x0} vs {c}"
    assert not detected_stealth, "stealthy FDI was detected (should be invisible to chi2)"
    print(f"[3] stealthy a=Hc: residual UNCHANGED (dJ={J1-J0:.2e}), estimate shifted by c, "
          f"NOT detected (J={J1:.2e} < thr={est.chi2_threshold:.2f}) OK")

    # 4) Determinism.
    e2 = _make_est()
    xa, ra, Ja = e2.estimate(z)
    e3 = _make_est()
    xb, rb, Jb = e3.estimate(z)
    assert np.array_equal(xa, xb) and Ja == Jb, "estimator not deterministic"
    print("[4] determinism: identical inputs -> identical estimate/J OK")

    print("ESTIMATOR SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
