import quam
from quam.threats import stuxnet_replay

# Island the system at 1 s so frequency has to be held by the local governors.
base = (quam.Scenario(name="replay", seed=7, horizon_s=120, n_microgrids=4)
        .with_dynamics(disturbances=[{"t_s": 1.0, "type": "island"}]))

provider, anchor, _ = stuxnet_replay.extension("governor")
scenario = (base.with_attack("stuxnet_replay", mode="governor", start_s=60, end_s=115,
                             gen_loss_frac=0.1)
            .with_provider(provider, after=anchor))
stats = scenario.run().threat_stats["stuxnet_replay"]

band = quam.describe_attack("stuxnet_replay")["options"]["alarm_band_hz"]["default"]
print(f"operator alarm band           {band:.2f} Hz")
print(f"physical max deviation        {stats['max_true_dev_hz']:.3f} Hz")
print(f"operator-view max deviation   {stats['max_shown_dev_hz']:.3f} Hz")
print(f"ticks in alarm, physical      {stats['ticks_true_alarm']}")
print(f"ticks in alarm, operator view {stats['ticks_shown_alarm']}")
print(f"first physical alarm at       {stats['first_true_alarm_s']:.0f} s")
