"""Weighted-Least-Squares DC state estimator + stealthy-FDI construction.

A faithful port of QuAM v1's
``WLSStateEstimator`` (``quam_microgrid/quam/model.py``) into the v2 package, so
the **FDI-vs-WLS** threat has a real estimator to attack and a
real bad-data detector to evade. This module is **pure estimation physics** — no
``WorldState`` coupling, no provider import — so it is unit-testable in isolation
and can be wired into either power backend (T0b) without a dependency cycle.

The DC state-estimation model (Abur & Expósito, *Power System State Estimation*,
2004):

    x̂ = (Hᵀ W H)⁻¹ Hᵀ W z          (WLS estimate of bus angles θ)
    r  = z − H x̂                     (measurement residual)
    J  = rᵀ W r   ~  χ²(m − n)        (bad-data test statistic)

Bad data is flagged when ``J > χ²(m−n, α)`` (χ² threshold via the Wilson-Hilferty
approximation). ``z`` stacks bus real-power injections and line flows; ``H`` is
the DC measurement Jacobian built from the bus susceptance matrix.

**Stealthy FDI (the honest core of the threat).** Liu, Ning & Reiter, "False Data
Injection Attacks against State Estimation in Electric Power Grids" (IEEE TSG,
2011): an attack vector of the form ``a = H c`` shifts the estimate by exactly
``c`` while leaving the residual **unchanged** — so the χ² detector cannot see it.
This is a **structural** property (``r_attacked ≡ r`` to numerical tolerance), NOT
a tuned/threshold trick — that is what makes the FDI genuinely stealthy and the
quantum counter (authenticated measurements) meaningful. ``construct_
stealthy_fdi`` returns ``H c``; ``estimate`` on ``z + Hc`` yields the same ``J``.

Requires numpy (already present via pandapower). RNG-free and deterministic:
identical inputs → identical estimate/residual/J.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as _np
    _HAS_NUMPY = True
except Exception:  # pragma: no cover - numpy is present in this env
    _HAS_NUMPY = False


class WLSStateEstimator:
    """DC weighted-least-squares state estimator with χ² bad-data detection.

    Parameters
    ----------
    bus_names:
        Ordered bus ids; ``bus_names[0]`` is the angle **reference** (θ=0),
        excluded from the state, so ``n_state = n_bus − 1``.
    adjacency:
        Undirected ``(bus_a, bus_b)`` lines (one measurement each). Order fixes the
        line-flow measurement order in ``z``.
    line_susceptance:
        Per-line susceptance ``b`` (pu) used in the DC Jacobian. Either a single
        scalar (applied to every line — back-compat) or a per-line sequence
        aligned with the **kept** ``adjacency`` order (T0b: build a consistent DC
        model from the real feeder's per-line reactances, so the estimator's DC
        flows track the same electrical network the AC solver solves.
        Non-positive entries are floored to a small
        positive susceptance so the Jacobian stays well-formed.
    sigma:
        Measurement std-dev (all measurements i.i.d.); ``W = I / σ²``.
    """

    def __init__(
        self,
        bus_names: List[str],
        adjacency: List[Tuple[str, str]],
        line_susceptance=10.0,
        sigma: float = 0.02,
    ) -> None:
        if not _HAS_NUMPY:
            raise RuntimeError("WLSStateEstimator requires numpy")

        self.bus_names = list(bus_names)
        self.bus_idx = {n: i for i, n in enumerate(self.bus_names)}
        self.n_bus = len(bus_names)
        self.n_state = self.n_bus - 1                     # reference bus excluded
        # Keep only lines whose BOTH endpoints are known buses, and carry the
        # per-line susceptance along IN LOCKSTEP so ``_build_H`` can use each line's
        # own ``b`` (T0b consistent-model requirement).
        scalar_b = not hasattr(line_susceptance, "__len__")
        self.adjacency_idx: List[Tuple[int, int]] = []
        self.b_lines: List[float] = []
        for k, (a, b_) in enumerate(adjacency):
            if a in self.bus_idx and b_ in self.bus_idx:
                self.adjacency_idx.append((self.bus_idx[a], self.bus_idx[b_]))
                bl = float(line_susceptance) if scalar_b else float(line_susceptance[k])
                self.b_lines.append(bl if bl > 1e-9 else 1e-9)   # floor non-positive
        self.n_line = len(self.adjacency_idx)
        self.n_meas = self.n_bus + self.n_line
        # Representative scalar (back-compat attribute / diagnostics).
        self.b = float(line_susceptance) if scalar_b else (
            float(_np.mean(self.b_lines)) if self.b_lines else 10.0
        )
        self.sigma = float(sigma)

        # Jacobian + precomputed WLS gain matrix.
        self._build_H()
        self.W = _np.eye(self.n_meas) / (self.sigma ** 2)
        self.G = self.H.T @ self.W @ self.H

        # χ² threshold via Wilson-Hilferty (α ≈ 0.005, z=2.576): tight enough to
        # keep DC-model-mismatch false positives low in small systems while still
        # catching a non-stealthy (non-Hc) bias. Ported verbatim from v1.
        dof = max(1, self.n_meas - self.n_state)
        z_a = 2.576
        wh = dof * (1.0 - 2.0 / (9 * dof) + z_a * (2.0 / (9 * dof)) ** 0.5) ** 3
        self.chi2_threshold = max(wh, dof + 2.0 * dof ** 0.5)
        self.dof = dof

        # Statistics.
        self.n_estimations = 0
        self.n_bad_data_detected = 0
        self.n_stealthy_bypasses = 0
        self.n_quantum_authenticated = 0
        self.total_J = 0.0
        self.max_J = 0.0

    # ------------------------------------------------------------------ #
    def _build_H(self) -> None:
        """Build the DC measurement Jacobian H (injections + line flows)."""
        H = _np.zeros((self.n_meas, self.n_state))

        # Bus susceptance matrix B (n_bus × n_bus), per-line b.
        B = _np.zeros((self.n_bus, self.n_bus))
        for (i, j), b in zip(self.adjacency_idx, self.b_lines):
            B[i, j] -= b
            B[j, i] -= b
            B[i, i] += b
            B[j, j] += b

        # Injection rows ∂P_i/∂θ_k (k = 1..n_bus-1; bus 0 = reference).
        for i in range(self.n_bus):
            for k in range(self.n_state):
                H[i, k] = B[i, k + 1]

        # Line-flow rows ∂P_ij/∂θ_k = ±b (each line's own susceptance).
        for idx, ((i, j), b) in enumerate(zip(self.adjacency_idx, self.b_lines)):
            row = self.n_bus + idx
            if i > 0:
                H[row, i - 1] = b
            if j > 0:
                H[row, j - 1] = -b

        self.H = H

    # ------------------------------------------------------------------ #
    def estimate(self, z) -> Tuple[Any, Any, float]:
        """WLS estimation. Returns ``(x_hat, residual, J)``."""
        self.n_estimations += 1
        z = _np.asarray(z, dtype=float)
        try:
            x_hat = _np.linalg.solve(self.G, self.H.T @ self.W @ z)
        except _np.linalg.LinAlgError:
            x_hat = _np.zeros(self.n_state)

        r = z - self.H @ x_hat
        J = float(r.T @ self.W @ r)

        self.total_J += J
        self.max_J = max(self.max_J, J)
        return x_hat, r, J

    def is_bad_data(self, J: float) -> bool:
        """χ² bad-data detection: ``J > threshold``."""
        detected = J > self.chi2_threshold
        if detected:
            self.n_bad_data_detected += 1
        return detected

    # ------------------------------------------------------------------ #
    def construct_stealthy_fdi(self, target_state_change):
        """Stealthy FDI vector ``a = H c`` (Liu et al. 2011).

        Adding ``a`` to ``z`` shifts ``x̂ → x̂ + c`` while leaving the residual
        (and thus ``J``) **unchanged** — undetectable by the χ² test. This is a
        structural property of ``a ∈ range(H)``, not a tuned magnitude: the
        stealth holds for any ``c``; only the induced state bias scales with it.
        """
        c = _np.asarray(target_state_change, dtype=float)
        self.n_stealthy_bypasses += 1
        return self.H @ c

    def construct_local_clock_bias(self, bus_idx: int, delta_phi: float):
        """Honest single-station GPS/clock-spoof measurement bias (the T4 threat).

        **NOT** ``a = H·(Δφ·e_bus)`` — that is the *global*, least-squares-consistent
        object "the measurement vector the true state would produce if it had
        shifted by Δφ at this bus", which requires spillover onto NEIGHBORING
        stations' own separately-metered rows (no single clock can produce that;
        a numerical check disproves the equivalence: LS-projection
        residual ≈ 43% of ‖a_local‖, and even 15-station best-fit coordination
        leaves a 26% residual).

        A synchrophasor's GPS-disciplined clock error rotates **only that
        station's own** locally-computed voltage/current phasors by the same
        ``Δφ`` — so any power computed *entirely* at that station (its own bus
        injection) is invariant (the local V–I phase difference is unchanged). The
        bias appears **only** on measurements that combine this station's
        (corrupted) angle with a *different*, honestly-timestamped station: the
        line-flow rows of lines incident to this bus, per line's own ``±b``
        sign convention (matching ``_build_H``'s line-flow rows), plus this bus's
        own injection row (``Δφ · B[bus,bus]``, the diagonal susceptance sum over
        every line touching it — also matching ``_build_H``'s injection rows).
        All other rows are exactly zero.

        Because this vector is generally **not** in ``range(H)``, it is generally
        **detectable** by the χ² test (unlike :meth:`construct_stealthy_fdi`) —
        stealthy only below a small, computable, per-bus ``Δφ`` (see the break-even
        the T4 threat computes from this method + :meth:`estimate`).
        """
        a = _np.zeros(self.n_meas)
        dphi = float(delta_phi)
        if 0 <= int(bus_idx) < self.n_bus:
            b_idx = int(bus_idx)
            diag = sum(b for (i, j), b in zip(self.adjacency_idx, self.b_lines)
                      if i == b_idx or j == b_idx)
            a[b_idx] = dphi * diag
            for k, ((i, j), b) in enumerate(zip(self.adjacency_idx, self.b_lines)):
                row = self.n_bus + k
                if i == b_idx:
                    a[row] += dphi * b
                if j == b_idx:
                    a[row] += -dphi * b
        return a

    def make_measurement_vector(
        self,
        bus_injections: Dict[str, float],
        line_flows: Optional[Dict[Tuple[str, str], float]] = None,
    ):
        """Build the measurement vector ``z`` from bus injections + line flows."""
        z = _np.zeros(self.n_meas)
        for name, val in bus_injections.items():
            if name in self.bus_idx:
                z[self.bus_idx[name]] = float(val)
        if line_flows:
            for idx, (i, j) in enumerate(self.adjacency_idx):
                src, dst = self.bus_names[i], self.bus_names[j]
                if (src, dst) in line_flows:
                    z[self.n_bus + idx] = float(line_flows[(src, dst)])
        return z

    # ------------------------------------------------------------------ #
    def get_stats(self) -> Dict[str, Any]:
        avg_J = self.total_J / max(1, self.n_estimations)
        return {
            "se_n_estimations": self.n_estimations,
            "se_n_bad_data_detected": self.n_bad_data_detected,
            "se_n_stealthy_bypasses": self.n_stealthy_bypasses,
            "se_n_quantum_authenticated": self.n_quantum_authenticated,
            "se_avg_residual_J": round(avg_J, 4),
            "se_max_residual_J": round(self.max_J, 4),
            "se_chi2_threshold": round(self.chi2_threshold, 4),
            "se_detection_rate": round(
                self.n_bad_data_detected / max(1, self.n_estimations), 4
            ),
        }


# ---------------------------------------------------------------------------
# Shared feeder → DC-estimator builder (one electrical model for BOTH the
# operator's binding AND the attacker's FDI construction).
# ---------------------------------------------------------------------------

def build_feeder_estimator(net, pcc_bus, head_line_limit_mw=None, sigma: float = 0.02):
    """Build a DC :class:`WLSStateEstimator` from a pandapower ``net`` + PCC bus.

    The single source of the estimator topology used by BOTH the power solver
    (the operator's security binding) and the FDI threat (the attacker's
    ``a = H c``), so the attacker's ``H`` is identically the operator's ``H`` —
    the Liu-2011 topology-knowledge assumption, made exact.

    Branches (with the T0b probe refinements): in-service lines
    MINUS open-switched lines (spurious loop flows otherwise), monitored with
    thermal ``limit_mw = max_i_ka·vn·√3``; PLUS in-service transformers for
    OBSERVABILITY (cigre_mv reaches the PCC only through trafos) with a BIG limit
    so only lines bind. Per-line ``b = 1/x_pu``. Reference = ``pcc_bus`` at index 0.
    ``head_line_limit_mw`` (opt-in) tightens the FIRST monitored line's limit so a
    single line binds (the honest FDI-hide demonstrator, §3).

    Returns ``(estimator, line_limits_mw, branch_is_line, bus_order, sn)`` — or
    ``(None, [], [], [], sn)`` if the model is degenerate (< 1 branch / < 2 buses).
    """
    import math

    sn = float(net.sn_mva)
    bus_index = [int(b) for b in net.bus.index]
    ref = int(pcc_bus)
    ordered = [ref] + [b for b in bus_index if b != ref]
    bus_names = [f"bus{b}" for b in ordered]

    open_lines = set()
    sw = getattr(net, "switch", None)
    if sw is not None and len(sw) > 0:
        open_lines = {int(r.element) for _, r in sw.iterrows()
                      if r.et == "l" and not bool(r.closed)}

    adjacency, b_lines, limits, is_line = [], [], [], []
    for li in net.line.index:
        if not bool(net.line.at[li, "in_service"]) or int(li) in open_lines:
            continue
        fb, tb = int(net.line.at[li, "from_bus"]), int(net.line.at[li, "to_bus"])
        vn = float(net.bus.at[fb, "vn_kv"])
        x_ohm = float(net.line.at[li, "x_ohm_per_km"]) * float(net.line.at[li, "length_km"])
        z_base = vn * vn / sn
        x_pu = x_ohm / z_base if z_base > 0 else 0.0
        adjacency.append((f"bus{fb}", f"bus{tb}"))
        b_lines.append((1.0 / x_pu) if x_pu > 1e-9 else 1e-9)
        limits.append(float(net.line.at[li, "max_i_ka"]) * vn * math.sqrt(3.0))
        is_line.append(True)
    tr = getattr(net, "trafo", None)
    if tr is not None and len(tr) > 0:
        for ti in net.trafo.index:
            if not bool(net.trafo.at[ti, "in_service"]):
                continue
            hv, lv = int(net.trafo.at[ti, "hv_bus"]), int(net.trafo.at[ti, "lv_bus"])
            vk = float(net.trafo.at[ti, "vk_percent"]) / 100.0
            s_tr = float(net.trafo.at[ti, "sn_mva"])
            x_pu = (vk * sn / s_tr) if s_tr > 0 else 0.0
            adjacency.append((f"bus{hv}", f"bus{lv}"))
            b_lines.append((1.0 / x_pu) if x_pu > 1e-9 else 1e-9)
            limits.append(1e6)   # trafo carried for observability, not bound
            is_line.append(False)

    if len(adjacency) < 1 or len(bus_names) < 2:
        return None, [], [], [], sn

    if head_line_limit_mw is not None:
        for k, is_ln in enumerate(is_line):
            if is_ln:
                limits[k] = float(head_line_limit_mw)
                break

    est = WLSStateEstimator(bus_names, adjacency, line_susceptance=b_lines, sigma=sigma)
    return est, limits, is_line, ordered, sn


__all__ = ["WLSStateEstimator", "build_feeder_estimator"]
