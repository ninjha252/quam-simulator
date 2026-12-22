"""Scale utilities — generate large, well-conditioned deployments.

Per measurement: `n_microgrids` scales
fine to 50+, and the wall for large bus counts is power-flow **convergence /
conditioning**, NOT time (a naive deep radial chain fails `LoadflowNotConverged`;
a SHALLOW tree converges well into the thousands). So this generator builds a
**star / shallow-tree** custom feeder (each microgrid on its own bus hanging off
a short backbone) that stays well-conditioned as N grows.

Honest ceiling (do NOT over-claim): ~50 microgrids on a ≤200-bus
feeder runs in seconds (analytic) to minutes (solver); 1000+ buses is a
*single-run* capability, not a large-batch regime on a laptop.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional


def make_large_deployment(
    n_microgrids: int,
    *,
    power_backend: str = "solver",
    quantum_backend: str = "analytic",
    horizon_s: float = 60.0,
    step_s: float = 1.0,
    coordination: str = "consensus",
    seed: int = 0,
) -> Dict[str, Any]:
    """Return a deployment-spec dict for ``n_microgrids`` microgrids on a
    well-conditioned **star** feeder (PCC + one bus per microgrid + a backbone
    hub), each with a modest PV + battery + diesel portfolio. Suitable for
    ``run_deployment`` / ``run_batch(run='deployment')`` scale tests.

    The star topology (each MG bus connects to a central hub bus, which connects
    to the PCC) keeps the power flow shallow and well-conditioned as N grows.
    """
    if n_microgrids < 1:
        raise ValueError(f"n_microgrids must be >= 1, got {n_microgrids}")

    buses = [{"name": "pcc", "vn_kv": 20.0}, {"name": "hub", "vn_kv": 20.0}]
    lines = [{"name": "l_pcc_hub", "from_bus": "pcc", "to_bus": "hub",
              "length_km": 0.3, "r": 0.3, "x": 0.25, "c_nf": 0.0, "max_i_ka": 5.0}]
    microgrids = []
    for i in range(n_microgrids):
        b = f"b{i}"
        buses.append({"name": b, "vn_kv": 20.0})
        # Short feeder from the hub to each MG bus (depth 2 from PCC -> shallow).
        lines.append({"name": f"l_{b}", "from_bus": "hub", "to_bus": b,
                      "length_km": 0.3, "r": 0.4, "x": 0.3, "c_nf": 0.0, "max_i_ka": 1.0})
        microgrids.append({
            "name": f"mg{i}", "bus": b,
            "load": {"base_load_kw": 300, "critical_load_kw": 150,
                     "flexible_load_kw": 60, "import_cap_kw": 120},
            "ders": [
                {"kind": "solar", "role": "generator", "capacity_kw": 200, "bus": b},
                {"kind": "battery", "role": "storage", "capacity_kw": 100, "bus": b,
                 "params": {"capacity_kwh": 200, "init_kwh": 100}},
                {"kind": "diesel", "role": "generator", "capacity_kw": 200, "bus": b,
                 "params": {"ramp_rate_frac_per_s": 0.0167, "fuel_tank_kwh": 100000}},
            ],
        })

    return {
        "name": f"scale_{n_microgrids}mg", "seed": seed,
        "horizon_s": horizon_s, "step_s": step_s,
        "power_backend": power_backend, "quantum_backend": quantum_backend,
        "feeder": {"buses": buses, "lines": lines, "pcc": "pcc", "injection_scale": 10.0},
        "microgrids": microgrids,
        "comms": {"coordination": coordination, "size_tier": "ieee13"},
    }


# ---------------------------------------------------------------------------
# Deployments on standard pandapower feeders (additive; see
# make_feeder_deployment). FeederSpec.import_ref already loads a pandapower JSON
# through quam.power.feeders.build_imported_feeder, so no converter is written:
# the loader builds the network, saves it with pandapower.to_json and points
# import_ref at the file.
# ---------------------------------------------------------------------------

#: network key -> (pandapower.networks builder name, builder kwargs, deactivate stock
#: loads/sgens so the microgrids are the feeder load, injection_scale, note)
FEEDER_NETWORKS: Dict[str, Any] = {
    "cigre_lv": ("create_cigre_network_lv", {}, True, 10.0,
                 "CIGRE LV benchmark, 44 buses (0.4 and 20 kV)"),
    "cigre_mv_der": ("create_cigre_network_mv", {"with_der": "pv_wind"}, False, 10.0,
                     "CIGRE MV benchmark with its stock PV and wind DER kept, 15 buses"),
    "case33bw": ("case33bw", {}, True, 25.0, "Baran-Wu 33-bus distribution feeder"),
    "mv_oberrhein": ("mv_oberrhein", {}, False, 40.0,
                     "Oberrhein MV grid, 179 buses, meshed; native loads kept for conditioning"),
    "ieee_eu_lv": ("ieee_european_lv_asymmetric", {}, False, 10.0,
                   "IEEE European LV test feeder, 907 buses; solved here with the BALANCED "
                   "power flow (asymmetric loads are summed over phases), an approximation"),
}


def make_feeder_deployment(
    network: str,
    n_microgrids: int,
    *,
    cache_dir: Any,
    power_backend: str = "solver",
    quantum_backend: str = "analytic",
    horizon_s: float = 30.0,
    step_s: float = 1.0,
    coordination: str = "consensus",
    seed: int = 0,
) -> Dict[str, Any]:
    """Deployment-spec dict placing ``n_microgrids`` on a standard pandapower network.

    The network JSON is written to ``cache_dir`` and referenced through
    ``feeder.import_ref``. The solver assigns microgrids to the network's load buses in
    first-appearance order (round-robin with ``bus_collision`` when there are more
    microgrids than load buses). Raises ImportError when pandapower is absent.
    """
    if n_microgrids < 1:
        raise ValueError(f"n_microgrids must be >= 1, got {n_microgrids}")
    if network not in FEEDER_NETWORKS:
        raise ValueError(f"unknown network {network!r}; choose from {sorted(FEEDER_NETWORKS)}")
    import pandapower as pp
    import pandapower.networks as nw

    fn_name, kwargs, strip, inj, _note = FEEDER_NETWORKS[network]
    net = getattr(nw, fn_name)(**kwargs)
    if strip:
        for tbl in ("load", "sgen"):
            if len(getattr(net, tbl, [])) > 0:
                getattr(net, tbl)["in_service"] = False
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / f"{network}.json"
    pp.to_json(net, str(path))

    microgrids = []
    for i in range(n_microgrids):
        microgrids.append({
            "name": f"mg{i}",
            "load": {"base_load_kw": 300, "critical_load_kw": 150,
                     "flexible_load_kw": 60, "import_cap_kw": 120},
            "ders": [
                {"kind": "solar", "role": "generator", "capacity_kw": 200},
                {"kind": "battery", "role": "storage", "capacity_kw": 100,
                 "params": {"capacity_kwh": 200, "init_kwh": 100}},
                {"kind": "diesel", "role": "generator", "capacity_kw": 200,
                 "params": {"ramp_rate_frac_per_s": 0.0167, "fuel_tank_kwh": 100000}},
            ],
        })
    return {
        "name": f"feeder_{network}_{n_microgrids}mg", "seed": seed,
        "horizon_s": horizon_s, "step_s": step_s,
        "power_backend": power_backend, "quantum_backend": quantum_backend,
        "feeder": {"import_ref": {"format": "json", "path": str(path)},
                   "injection_scale": inj},
        "microgrids": microgrids,
        "comms": {"coordination": coordination, "size_tier": "ieee13"},
    }


__all__ = ["make_large_deployment", "make_feeder_deployment", "FEEDER_NETWORKS"]
