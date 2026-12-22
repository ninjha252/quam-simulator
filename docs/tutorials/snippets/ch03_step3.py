import quam

base = quam.Scenario(seed=7, horizon_s=12).with_power(
    "analytic", n_microgrids=3, base_load_kw=100, critical_load_kw=30)


def show(label, disturbances):
    result = base.with_dynamics(disturbances=disturbances).run()
    nadir = result.freq_nadir_hz
    nadir_text = "none (collapsed)" if nadir is None else f"{nadir:.4f} Hz"
    print(f"{label:22s} nadir {nadir_text:17s} "
          f"max ROCOF {result.rocof_hz_s:7.4f} Hz/s  "
          f"UFLS stage {result.freq_stats['ufls_stage']}  collapsed {result.collapsed}")


island = {"t_s": 2, "type": "island"}
show("grid-tied, lose 200 kW", [{"t_s": 2, "type": "gen_trip", "magnitude_kw": 200}])
for lost_kw in (0, 50, 100, 200):
    trip = [{"t_s": 2, "type": "gen_trip", "magnitude_kw": lost_kw}] if lost_kw else []
    show(f"islanded, lose {lost_kw} kW", [island] + trip)
