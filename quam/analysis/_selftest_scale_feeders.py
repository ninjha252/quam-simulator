"""Self-test for the standard-feeder loader (quam.analysis.scale.make_feeder_deployment).

Checks: the spec uses FeederSpec.import_ref (no converter); a tiny deployment on case33bw
and on the CIGRE MV network runs on the pandapower backend with plausible bus voltages;
bad arguments raise; make_large_deployment is unchanged. Skips cleanly without pandapower.

Run:  python3 -m quam.analysis._selftest_scale_feeders
"""
from __future__ import annotations

import tempfile
import warnings


def run() -> bool:
    """Return False (skipped) when pandapower is missing, True when all checks pass."""
    try:
        import pandapower  # noqa: F401
    except ImportError:
        print("scale feeders selftest SKIPPED (pandapower not installed)")
        return False
    warnings.simplefilter("ignore")
    from quam.analysis.scale import FEEDER_NETWORKS, make_feeder_deployment, make_large_deployment
    from quam.deploy.run import run_deployment

    cache = tempfile.mkdtemp(prefix="quam_feeders_selftest_")
    assert set(FEEDER_NETWORKS) == {"cigre_lv", "cigre_mv_der", "case33bw", "mv_oberrhein",
                                    "ieee_eu_lv"}
    for bad in (0, -1):
        try:
            make_feeder_deployment("case33bw", bad, cache_dir=cache)
        except ValueError:
            pass
        else:
            raise AssertionError("n_microgrids < 1 must raise")
    try:
        make_feeder_deployment("ieee123", 1, cache_dir=cache)
    except ValueError:
        pass
    else:
        raise AssertionError("IEEE 123-bus is not available and must not be accepted")

    for net, n in (("case33bw", 3), ("cigre_mv_der", 2)):
        spec = make_feeder_deployment(net, n, cache_dir=cache, horizon_s=4.0)
        assert spec["feeder"]["import_ref"]["format"] == "json"
        assert [m["name"] for m in spec["microgrids"]] == [f"mg{i}" for i in range(n)]
        r = run_deployment(spec)
        assert r["backend"] == "pandapower", (net, r["backend"])
        assert r["bus_voltage_min"] is not None and 0.8 < r["bus_voltage_min"] <= 1.1, r
        assert r["bus_voltage_max"] < 1.2, r

    base = make_large_deployment(2)
    assert base["feeder"]["pcc"] == "pcc" and len(base["microgrids"]) == 2
    print("scale feeders selftest OK")
    return True


if __name__ == "__main__":
    run()
