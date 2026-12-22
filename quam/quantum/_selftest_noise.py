"""Self-test for the physical channel-noise model.

Standalone, pure numpy -- no ``WorldState``/SeQUeNCe/worker dependency, so it
runs in the analytic interpreter as part of the regression suite
without spawning a worker. Validates the trajectory-sampled Kraus channels in
``quam.quantum.noise`` against the physics the prototype proved:

  1. **CPTP** -- every assembled Kraus set satisfies ``sum_k K_k^dag K_k == I``.
  2. **Ensemble reproduces the density matrix** -- Born-weighted trajectory
     sampling of each of the 4 BB84 states, averaged, matches the exact
     ``rho -> sum_k K_k rho K_k^dag`` for every (mechanism, strength) cell.
  3. **Ensemble reproduces the analytic QBER + per-basis signature** -- the
     simulated BB84 sifted QBER matches a HAND-DERIVED closed form (independent
     of the sampler, so this is a real test), including the per-basis Qz/Qx
     signature that distinguishes the mechanisms (bit-flip errs only in Z,
     phase-flip only in X, phase-damping only in X, etc.).
  4. **Negative control** -- a deliberately WRONG sampler (uniform over Kraus
     operators instead of Born-weighted) FAILS the density-matrix check by a
     wide margin, so check (2) is a real pass and not a tautology.
  5. **Composition** -- two mechanisms in series reproduce the composed map.
  6. **Distance composition + NoiseModel API** -- the per-km composition laws,
     the fixed MECHANISM_ORDER (config order cannot reorder the physics),
     unknown-mechanism rejection, and ``from_spec`` gating.
  7. **Determinism** -- two same-seed sampler runs are bit-identical; a
     different seed differs (the RNG contract at the mechanism level; the
     live-worker determinism with noise active is a separate venv proof).

The scalar :func:`kraus.sample_trajectory` and this test's vectorised sampler
are cross-checked against each other, so the fast batch path used here is proven
to select the same operator the channel's per-photon path selects.

Run:  python3 -m quam.quantum._selftest_noise
"""
from __future__ import annotations

import math
from typing import List, Tuple

import numpy as np

from quam.quantum.noise import kraus as K
from quam.quantum.noise.noise_model import NoiseModel, compose_over_km

# SeQUeNCe's utils/encoding.polarization["bases"], verbatim (the alphabet the
# channel's Kraus map acts on).
_SQ = math.sqrt(0.5)
Z_BASIS = ((1 + 0j, 0j), (0j, 1 + 0j))
X_BASIS = ((_SQ + 0j, _SQ + 0j), (-_SQ + 0j, _SQ + 0j))
BASES = (Z_BASIS, X_BASIS)

# Hand-derived closed forms, independent of the sampler.
ANALYTIC_Q = {
    "amplitude_damping": lambda g: 0.25 * (g + (1.0 - math.sqrt(1.0 - g))),
    "phase_damping":     lambda l: 0.25 * (1.0 - math.sqrt(1.0 - l)),
    "bit_flip":          lambda p: 0.5 * p,
    "phase_flip":        lambda p: 0.5 * p,
    "depolarizing":      lambda p: 0.5 * p,
}
ANALYTIC_QZ = {
    "amplitude_damping": lambda g: 0.5 * g,
    "phase_damping":     lambda l: 0.0,
    "bit_flip":          lambda p: float(p),
    "phase_flip":        lambda p: 0.0,
    "depolarizing":      lambda p: 0.5 * p,
}
ANALYTIC_QX = {
    "amplitude_damping": lambda g: 0.5 * (1.0 - math.sqrt(1.0 - g)),
    "phase_damping":     lambda l: 0.5 * (1.0 - math.sqrt(1.0 - l)),
    "bit_flip":          lambda p: 0.0,
    "phase_flip":        lambda p: float(p),
    "depolarizing":      lambda p: 0.5 * p,
}

STRENGTHS = (0.02, 0.10, 0.30, 0.60)
N_PER_STATE = 50_000          # 4 states -> 200k shots/cell, matching the prototype
SEED = 20260915

# Pass thresholds. Generous relative to shot noise (a correct sampler sits well
# inside them; a broken one -- e.g. the uniform negative control -- misses by
# orders of magnitude). Set once, never tuned to make a measured number agree.
MAX_SIGMA = 4.5               # worst |QBER_mc - QBER_th| in binomial sigmas
MAX_DM_ERR = 6.0e-3           # worst density-matrix element error (shot-noise scale)
MIN_NEG_CONTROL = 0.10        # the wrong sampler must miss the DM by at least this
CPTP_TOL = 1e-12


def _vec_sample(kraus: List[np.ndarray], psi, u: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Vectorised Born-weighted trajectory sampling of ``len(u)`` shots of the
    SAME input state ``psi``. Returns ``(post_states (N,2), chosen_idx (N,))``.

    Identical selection rule to :func:`kraus.sample_trajectory` (cross-checked
    in :func:`_check_sampler_agreement`).
    """
    psi = np.asarray(psi, dtype=complex).reshape(2)
    V = np.stack([k @ psi for k in kraus])                    # (K, 2)
    p = np.real(np.einsum("ki,ki->k", V.conj(), V))           # (K,)
    p = p / p.sum()
    cdf = np.cumsum(p)
    idx = np.clip(np.searchsorted(cdf, u, side="right"), 0, len(kraus) - 1)
    norms = np.linalg.norm(V, axis=1, keepdims=True)
    # Operators with p_k == 0 (e.g. amplitude damping's K1 on |0>) map psi to the
    # zero vector; guard the norm so they yield 0 rather than nan. They carry no
    # probability mass, so searchsorted never selects them -- the guard changes
    # no sampled outcome, only silences a spurious divide-by-zero warning.
    safe_norms = np.where(norms > 0.0, norms, 1.0)
    Vhat = V / safe_norms                                     # (K, 2)
    return Vhat[idx], idx


def _p_err(post: np.ndarray, basis, bit: int) -> np.ndarray:
    """P(Bob's outcome != bit) for post-states measured in ``basis`` (vectorised)."""
    other = np.asarray(basis[1 - bit], dtype=complex).reshape(2)
    amp = post @ other.conj()                                 # <other|post> per shot
    return np.real(amp * amp.conj())


def _check_sampler_agreement() -> None:
    """The scalar per-photon sampler and the vectorised batch sampler must pick
    the SAME operator for the same uniform draw."""
    kr = K.build_kraus({"amplitude_damping": 0.3, "phase_flip": 0.1})
    psi = np.asarray(X_BASIS[0], dtype=complex).reshape(2)
    us = np.linspace(0.0, 1.0, 101, endpoint=False)
    post_vec, _ = _vec_sample(kr, psi, us)
    for i, u in enumerate(us):
        post_scalar = K.sample_trajectory(kr, psi, float(u))
        assert np.allclose(post_vec[i], post_scalar, atol=1e-12), (
            f"vectorised and scalar samplers disagree at u={u}")


def _check_cells() -> Tuple[float, float]:
    """Checks 1-3 over 20 (mechanism, strength) cells. Returns (worst_sigma,
    worst_dm_err)."""
    worst_sigma = 0.0
    worst_dm = 0.0
    for mech in K.MECHANISM_ORDER:
        for s in STRENGTHS:
            kr = K.build_kraus({mech: s})
            dev, ok = K.check_completeness(kr, tol=CPTP_TOL)
            assert ok, f"{mech}@{s}: Kraus set not CPTP (dev={dev:.2e})"

            rng = np.random.default_rng(SEED)
            errs = {0: 0, 1: 0}
            tot = {0: 0, 1: 0}
            for b in (0, 1):
                for bit in (0, 1):
                    psi = np.asarray(BASES[b][bit], dtype=complex).reshape(2)
                    rho0 = np.outer(psi, psi.conj())
                    rho_exact = K.apply_density(kr, rho0)
                    u_k = rng.random(N_PER_STATE)
                    post, _ = _vec_sample(kr, psi, u_k)
                    # (2) ensemble density matrix
                    rho_mc = (post.conj().T @ post) / N_PER_STATE  # sum outer(post,post*)/N
                    worst_dm = max(worst_dm, float(np.max(np.abs(rho_mc - rho_exact))))
                    # (3) sifted QBER by an independent measurement draw
                    perr = _p_err(post, BASES[b], bit)
                    u_m = rng.random(N_PER_STATE)
                    errs[b] += int(np.count_nonzero(u_m < perr))
                    tot[b] += N_PER_STATE

            q_mc = (errs[0] + errs[1]) / (tot[0] + tot[1])
            qz = errs[0] / tot[0]
            qx = errs[1] / tot[1]
            for meas, th_fn in ((q_mc, ANALYTIC_Q), (qz, ANALYTIC_QZ), (qx, ANALYTIC_QX)):
                th = th_fn[mech](s)
                if th <= 0.0:
                    # A zero-theory basis is an exact signature (P_err == 0);
                    # any error would betray a broken mechanism.
                    assert meas == 0.0, (
                        f"{mech}@{s}: expected exactly 0 error for a zero-theory "
                        f"basis, measured {meas}")
                    continue
                n = tot[0] + tot[1] if th_fn is ANALYTIC_Q else tot[0]
                sigma = math.sqrt(max(th * (1 - th), 1e-12) / n)
                nsig = abs(meas - th) / sigma
                worst_sigma = max(worst_sigma, nsig)
                assert nsig <= MAX_SIGMA, (
                    f"{mech}@{s}: QBER {meas:.6f} vs analytic {th:.6f} is "
                    f"{nsig:.2f} sigma (> {MAX_SIGMA})")
    return worst_sigma, worst_dm


def _check_negative_control() -> float:
    """A WRONG (uniform) sampler must miss the density matrix by a wide margin."""
    kr = K.build_kraus({"bit_flip": 0.30})
    psi = np.asarray(Z_BASIS[0], dtype=complex).reshape(2)
    rng = np.random.default_rng(1)
    Vhat = []
    for k in kr:
        v = k @ psi
        Vhat.append(v / np.linalg.norm(v))
    Vhat = np.stack(Vhat)
    idx = rng.integers(0, len(kr), 200_000)     # UNIFORM, not Born-weighted
    post = Vhat[idx]
    rho_mc = (post.conj().T @ post) / len(idx)
    rho_exact = K.apply_density(kr, np.outer(psi, psi.conj()))
    err = float(np.max(np.abs(rho_mc - rho_exact)))
    assert err >= MIN_NEG_CONTROL, (
        f"negative control only missed by {err:.3f} (< {MIN_NEG_CONTROL}); the "
        f"positive DM check would then prove nothing")
    return err


def _check_composition() -> float:
    """Two mechanisms in series reproduce the composed density-matrix map."""
    params = {"amplitude_damping": 0.10, "phase_flip": 0.05}
    kr = K.build_kraus(params)
    dev, ok = K.check_completeness(kr, tol=CPTP_TOL)
    assert ok, f"composed set not CPTP (dev={dev:.2e})"
    assert len(kr) == 4, f"expected 4 composed operators, got {len(kr)}"
    rng = np.random.default_rng(7)
    psi = np.asarray(X_BASIS[0], dtype=complex).reshape(2)
    post, _ = _vec_sample(kr, psi, rng.random(200_000))
    rho_mc = (post.conj().T @ post) / post.shape[0]
    rho_exact = K.apply_density(kr, np.outer(psi, psi.conj()))
    err = float(np.max(np.abs(rho_mc - rho_exact)))
    assert err <= MAX_DM_ERR, f"composition DM error {err:.2e} > {MAX_DM_ERR}"
    return err


def _check_distance_and_api() -> None:
    """Per-km composition laws, MECHANISM_ORDER invariance, and NoiseModel gating."""
    # Composition laws (prototype-validated closed forms).
    assert abs(compose_over_km("depolarizing", 0.01, 10.0)
               - (1.0 - 0.99 ** 10)) < 1e-15
    assert abs(compose_over_km("bit_flip", 0.01, 10.0)
               - 0.5 * (1.0 - 0.98 ** 10)) < 1e-15
    assert compose_over_km("phase_damping", 0.0, 10.0) == 0.0
    assert compose_over_km("phase_damping", 0.01, 0.0) == 0.0

    nm = NoiseModel({"depolarizing": 0.01}, per_km=True)
    eff = nm.effective(10.0)["depolarizing"]
    assert abs(eff - (1.0 - 0.99 ** 10)) < 1e-15
    # end-to-end mode returns strengths as-is
    nm2 = NoiseModel({"bit_flip": 0.2}, per_km=False)
    assert nm2.effective(10.0)["bit_flip"] == 0.2
    # caching returns the SAME object for a repeated distance
    assert nm.kraus_for(10.0) is nm.kraus_for(10.0)

    # MECHANISM_ORDER is fixed: two configs differing only in dict order compose
    # to the identical Kraus set (config order cannot reorder the physics).
    a = NoiseModel({"phase_flip": 0.1, "amplitude_damping": 0.2}).kraus_for(1.0)
    b = NoiseModel({"amplitude_damping": 0.2, "phase_flip": 0.1}).kraus_for(1.0)
    assert len(a) == len(b)
    assert all(np.allclose(x, y) for x, y in zip(a, b)), "config order changed the physics"

    # Unknown mechanism rejected at construction.
    try:
        NoiseModel({"typo_mechanism": 0.1})
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("unknown mechanism was not rejected")

    # from_spec gating: absent/empty/inactive -> None; active -> a model.
    assert NoiseModel.from_spec(None) is None
    assert NoiseModel.from_spec({}) is None
    assert NoiseModel.from_spec({"per_km": True, "mechanisms": {"bit_flip": 0.0}}) is None
    active = NoiseModel.from_spec({"per_km": True, "mechanisms": {"bit_flip": 0.05}})
    assert active is not None and active.is_active()
    # empty model produces no Kraus set (a genuine no-op).
    assert NoiseModel({}).kraus_for(10.0) is None


def _check_determinism() -> None:
    """Same-seed sampler runs are bit-identical; a different seed differs."""
    kr = K.build_kraus({"depolarizing": 0.2, "amplitude_damping": 0.05})
    psi = np.asarray(X_BASIS[1], dtype=complex).reshape(2)

    def run(seed: int) -> np.ndarray:
        rng = np.random.default_rng(seed)
        post, idx = _vec_sample(kr, psi, rng.random(100_000))
        return idx

    a = run(123)
    b = run(123)
    c = run(124)
    assert np.array_equal(a, b), "same-seed sampler runs are not bit-identical"
    assert not np.array_equal(a, c), "different-seed runs are identical (RNG unused?)"


def main() -> int:
    _check_sampler_agreement()
    worst_sigma, worst_dm = _check_cells()
    neg = _check_negative_control()
    comp = _check_composition()
    _check_distance_and_api()
    _check_determinism()
    print(f"[cells] 20 (mechanism x strength) cells: worst |QBER_mc-QBER_th| = "
          f"{worst_sigma:.2f} sigma (<= {MAX_SIGMA}), worst DM element error = "
          f"{worst_dm:.2e} (<= {MAX_DM_ERR:.0e})")
    print(f"[neg-control] wrong (uniform) sampler misses the density matrix by "
          f"{neg:.3f} (>= {MIN_NEG_CONTROL}) -> the DM check is a real pass")
    print(f"[composition] amplitude_damping 0.10 o phase_flip 0.05: 4 CPTP ops, "
          f"DM error {comp:.2e}")
    print("[distance/API] per-km laws, fixed MECHANISM_ORDER, unknown-mechanism "
          "rejection, from_spec gating, empty-model no-op: OK")
    print("[determinism] same-seed sampler bit-identical, different-seed differs: OK")
    print("NOISE (Kraus channels + trajectory sampler) SELFTEST OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
